import * as fs from 'node:fs/promises';
import * as path from 'node:path';
import * as vscode from 'vscode';
import { Cli, CliNotFoundError } from './cli';
import { allowNextLineComment, errorMessage, parseScan, scanExclusionLine, ScanFinding } from './core';
import { debounce, Repo, Repositories } from './repos';

const source = 'git-sops';
/** A full scan repeats at most this often; saves rescan their file at once. */
const fullScanInterval = 10 * 60 * 1000;

/**
 * Runs `git-sops scan` in the background and shows likely secrets in files git-sops does not
 * protect as diagnostics. The CLI caches results per file, so a repeated full scan reads only
 * changed files.
 */
export class SecretScanner implements vscode.CodeActionProvider, vscode.Disposable {
  static readonly providedCodeActionKinds = [vscode.CodeActionKind.QuickFix];

  private readonly diagnostics = vscode.languages.createDiagnosticCollection(source);
  /** The files each repository's last full scan reported, so the next one can clear them. */
  private readonly owned = new Map<string, Set<string>>();
  private readonly lastFull = new Map<string, number>();
  private readonly running = new Map<string, Promise<void>>();
  private readonly pendingSaves = new Map<string, vscode.Uri[]>();
  private unsupported = false;
  private readonly disposables: vscode.Disposable[] = [];

  constructor(
    private readonly cli: Cli,
    private readonly repos: Repositories,
    private readonly log: vscode.LogOutputChannel,
  ) {
    const flushSaves = debounce(() => void this.flushSaves(), 500);
    this.disposables.push(
      this.diagnostics,
      { dispose: () => flushSaves.cancel() },
      repos.onDidChange(() => void this.scanDue()),
      vscode.workspace.onDidSaveTextDocument((doc) => {
        const repo = doc.uri.scheme === 'file' ? repos.repoFor(doc.uri) : undefined;
        if (repo && this.enabled()) {
          const list = this.pendingSaves.get(repo.key) ?? [];
          list.push(doc.uri);
          this.pendingSaves.set(repo.key, list);
          flushSaves();
        }
      }),
      vscode.workspace.onDidDeleteFiles((e) => e.files.forEach((uri) => this.diagnostics.delete(uri))),
      vscode.workspace.onDidChangeConfiguration((e) => {
        if (e.affectsConfiguration('gitSops.scan')) {
          this.lastFull.clear();
          if (!this.enabled()) {
            this.diagnostics.clear();
            this.owned.clear();
          }
          void this.scanDue();
        }
      }),
    );
  }

  private enabled(): boolean {
    return !this.unsupported && vscode.workspace.getConfiguration('gitSops.scan').get('enabled', true);
  }

  private minConfidence(): string {
    return vscode.workspace.getConfiguration('gitSops.scan').get('minConfidence', 'medium');
  }

  /** Full scans of the repositories whose last one is older than the interval. */
  private async scanDue(): Promise<void> {
    if (!this.enabled()) {
      return;
    }
    for (const repo of this.repos.all()) {
      if (Date.now() - (this.lastFull.get(repo.key) ?? 0) > fullScanInterval) {
        await this.scanRepo(repo);
      }
    }
  }

  /** Scans every repository now, for the command. Returns the number of findings. */
  async scanAll(): Promise<number> {
    if (this.unsupported) {
      void vscode.window.showWarningMessage('git-sops: this git-sops has no scan command. Update it with git-sops update.');
      return 0;
    }
    let total = 0;
    await vscode.window.withProgress({ location: vscode.ProgressLocation.Notification, title: 'git-sops: scanning for secrets' }, async () => {
      for (const repo of this.repos.all()) {
        total += (await this.scanRepo(repo)) ?? 0;
      }
    });
    return total;
  }

  /** Scans a whole repository and replaces its diagnostics. */
  scanRepo(repo: Repo): Promise<number | undefined> {
    const running = this.running.get(repo.key);
    if (running) {
      return running.then(() => this.countFor(repo));
    }
    this.lastFull.set(repo.key, Date.now());
    const work = this.run(repo, []).then((findings) => {
      if (findings) {
        this.replace(repo, findings, undefined);
      }
    });
    this.running.set(repo.key, work);
    return work.finally(() => this.running.delete(repo.key)).then(() => this.countFor(repo));
  }

  /** Scans some files of a repository and replaces only their diagnostics. */
  async scanFiles(repo: Repo, files: vscode.Uri[]): Promise<void> {
    const findings = await this.run(repo, files.map((f) => f.fsPath));
    if (findings) {
      this.replace(repo, findings, files);
    }
  }

  private async flushSaves(): Promise<void> {
    const saves = [...this.pendingSaves];
    this.pendingSaves.clear();
    for (const [key, files] of saves) {
      const repo = this.repos.all().find((r) => r.key === key);
      if (repo) {
        await this.scanFiles(repo, files);
      }
    }
  }

  private countFor(repo: Repo): number {
    let n = 0;
    for (const key of this.owned.get(repo.key) ?? []) {
      n += this.diagnostics.get(vscode.Uri.parse(key))?.length ?? 0;
    }
    return n;
  }

  private async run(repo: Repo, paths: string[]): Promise<ScanFinding[] | undefined> {
    try {
      const args = ['scan', '--json', '--min-confidence', this.minConfidence(), ...paths];
      const result = await this.cli.run(args, repo.root.fsPath, { lowPriority: true, timeoutMs: 10 * 60 * 1000 });
      if (!result.text.trim()) {
        if (/unknown command "scan"/.test(result.stderr)) {
          this.unsupported = true;
          this.log.warn('This git-sops has no scan command; scanning is off until it is updated.');
        } else {
          this.log.warn(`git-sops scan failed: ${errorMessage(result.stderr, result.code)}`);
        }
        return undefined;
      }
      return parseScan(result.text).findings; // exit code 1 only means it found something
    } catch (error) {
      if (!(error instanceof CliNotFoundError)) {
        this.log.warn(`git-sops scan failed: ${error instanceof Error ? error.message : String(error)}`);
      }
      return undefined;
    }
  }

  /** Sets diagnostics from findings; files = undefined means the whole repository was scanned. */
  private replace(repo: Repo, findings: ScanFinding[], files: vscode.Uri[] | undefined): void {
    const byFile = new Map<string, { uri: vscode.Uri; list: vscode.Diagnostic[] }>();
    for (const f of findings) {
      const uri = vscode.Uri.joinPath(repo.root, ...f.path.split('/'));
      const entry = byFile.get(uri.toString()) ?? { uri, list: [] };
      entry.list.push(toDiagnostic(f));
      byFile.set(uri.toString(), entry);
    }
    const owned = this.owned.get(repo.key) ?? new Set<string>();
    const cleared = files ? files.map((f) => f.toString()) : [...owned];
    for (const key of cleared) {
      if (!byFile.has(key)) {
        this.diagnostics.delete(vscode.Uri.parse(key));
        owned.delete(key);
      }
    }
    for (const [key, { uri, list }] of byFile) {
      this.diagnostics.set(uri, list);
      owned.add(key);
    }
    this.owned.set(repo.key, owned);
  }

  provideCodeActions(document: vscode.TextDocument, _range: vscode.Range, context: vscode.CodeActionContext): vscode.CodeAction[] {
    const ours = context.diagnostics.filter((d) => d.source === source);
    if (ours.length === 0) {
      return [];
    }
    const name = path.basename(document.uri.fsPath);
    const actions: vscode.CodeAction[] = [];
    const comment = allowNextLineComment(document.languageId, document.fileName);
    for (const diagnostic of ours) {
      if (comment) {
        const line = document.lineAt(diagnostic.range.start.line);
        const indent = line.text.slice(0, line.firstNonWhitespaceCharacterIndex);
        const allow = new vscode.CodeAction('Allow this value (git-sops:allow-next-line)', vscode.CodeActionKind.QuickFix);
        allow.diagnostics = [diagnostic];
        allow.edit = new vscode.WorkspaceEdit();
        allow.edit.insert(document.uri, line.range.start, `${indent}${comment}${document.eol === vscode.EndOfLine.CRLF ? '\r\n' : '\n'}`);
        actions.push(allow);
      }
    }
    const protect = new vscode.CodeAction(`Protect ${name} with git-sops`, vscode.CodeActionKind.QuickFix);
    protect.diagnostics = ours;
    protect.isPreferred = true;
    protect.command = { title: protect.title, command: 'gitSops.protectFile', arguments: [document.uri] };
    const exclude = new vscode.CodeAction(`Don't scan ${name} (.gitattributes)`, vscode.CodeActionKind.QuickFix);
    exclude.diagnostics = ours;
    exclude.command = { title: exclude.title, command: 'gitSops.excludeFromScan', arguments: [document.uri] };
    return [protect, ...actions, exclude];
  }

  /** Adds "<path> -git-sops-scan" to the repository's .gitattributes and clears the file. */
  async excludeFromScan(uri: vscode.Uri): Promise<boolean> {
    const repo = this.repos.repoFor(uri);
    if (!repo) {
      return false;
    }
    const rel = path.relative(repo.root.fsPath, uri.fsPath).split(path.sep).join('/');
    const attributes = path.join(repo.root.fsPath, '.gitattributes');
    const line = scanExclusionLine(rel);
    let text = '';
    try {
      text = await fs.readFile(attributes, 'utf8');
    } catch {
      // no .gitattributes yet
    }
    if (!text.split(/\r?\n/).includes(line)) {
      const eol = text.includes('\r\n') ? '\r\n' : '\n';
      const separator = text === '' || text.endsWith('\n') ? '' : eol;
      await fs.writeFile(attributes, `${text}${separator}${line}${eol}`);
    }
    await this.scanFiles(repo, [uri]);
    void vscode.window.showInformationMessage(`git-sops: added "${line}" to .gitattributes. Commit it to skip ${path.basename(uri.fsPath)} for everyone.`);
    return true;
  }

  dispose(): void {
    this.disposables.forEach((d) => d.dispose());
  }
}

function toDiagnostic(f: ScanFinding): vscode.Diagnostic {
  const range = new vscode.Range(f.line - 1, f.column - 1, f.line - 1, Math.max(f.column, f.endColumn) - 1);
  const severity = f.confidence === 'low' ? vscode.DiagnosticSeverity.Information : vscode.DiagnosticSeverity.Warning;
  const diagnostic = new vscode.Diagnostic(
    range,
    `${f.description} (${f.redacted}) in a file git-sops does not protect. Protect the file, move the value out of the repository, or allow it.`,
    severity,
  );
  diagnostic.source = source;
  diagnostic.code = f.rule;
  return diagnostic;
}

