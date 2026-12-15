import * as path from 'node:path';
import * as vscode from 'vscode';
import { Cli, CliNotFoundError } from './cli';
import { displayVersion, errorMessage, isLockedKeyError, isValidDuration, looksEncrypted, warningLines } from './core';
import { Decorations } from './decorations';
import { DecryptedContent, decryptedScheme, decryptedUri, fileUriOf } from './decrypted';
import { LocalHistory } from './localHistory';
import { pathKey, Repo, Repositories } from './repos';
import { SecretScanner } from './scan';
import { StatusBar } from './statusBar';
import { Updates } from './updates';

/** Returned from activate, for the integration tests. */
export interface Api {
  repos: Repositories;
  scanner: SecretScanner;
  updates: Updates;
  refresh(): Promise<void>;
}

export function activate(context: vscode.ExtensionContext): Api {
  const log = vscode.window.createOutputChannel('git-sops', { log: true });
  const cli = new Cli(log);
  const repos = new Repositories(cli, log);
  const decrypted = new DecryptedContent(cli, repos);
  const decorations = new Decorations(repos);
  const history = new LocalHistory(repos, context.workspaceState, log);
  const updates = new Updates(cli, context.globalState, log);
  const actions = new Actions(cli, repos, decrypted, updates, log);
  const scanner = new SecretScanner(cli, repos, log);
  const config = () => vscode.workspace.getConfiguration('gitSops');

  const prompted = new Set<string>();
  const promptIfSealed = (editor: vscode.TextEditor | undefined) => {
    const doc = editor?.document;
    if (!doc || doc.uri.scheme !== 'file' || !config().get('promptOnSealedFile', true) || !repos.fileFor(doc.uri)) {
      return;
    }
    const key = pathKey(doc.uri);
    if (prompted.has(key) || !looksEncrypted(doc.getText())) {
      return;
    }
    prompted.add(key);
    void vscode.window
      .showInformationMessage(`${path.basename(doc.uri.fsPath)} is sealed: it holds SOPS ciphertext.`, 'Open Decrypted', 'Unseal File')
      .then((choice) => {
        if (choice === 'Open Decrypted') {
          void actions.openDecrypted(doc.uri);
        } else if (choice === 'Unseal File') {
          void actions.unsealFiles(doc.uri);
        }
      });
  };

  let poll: NodeJS.Timeout | undefined;
  const schedulePolling = () => {
    clearInterval(poll);
    const seconds = config().get<number>('refreshInterval', 60);
    if (seconds > 0) {
      poll = setInterval(() => {
        if (vscode.window.state.focused) {
          void repos.refresh();
        }
      }, Math.max(5, seconds) * 1000);
    }
  };
  schedulePolling();

  const command = (id: string, fn: (...args: any[]) => unknown) => vscode.commands.registerCommand(id, fn);
  context.subscriptions.push(
    log,
    repos,
    decrypted,
    decorations,
    history,
    updates,
    new StatusBar(repos, updates),
    { dispose: () => clearInterval(poll) },
    vscode.window.registerFileDecorationProvider(decorations),
    vscode.workspace.registerTextDocumentContentProvider(decryptedScheme, decrypted),
    scanner,
    vscode.languages.registerCodeActionsProvider({ scheme: 'file' }, scanner, { providedCodeActionKinds: SecretScanner.providedCodeActionKinds }),
    repos.onDidChange(() => updateContextKeys(repos)),
    vscode.window.onDidChangeActiveTextEditor(promptIfSealed),
    vscode.workspace.onDidChangeConfiguration((e) => {
      if (e.affectsConfiguration('gitSops.refreshInterval')) {
        schedulePolling();
      }
      if (e.affectsConfiguration('gitSops.path')) {
        void repos.refresh();
      }
    }),
    command('gitSops.seal', (arg?: unknown) => actions.seal(arg)),
    command('gitSops.unseal', (arg?: unknown) => actions.unseal(arg)),
    command('gitSops.unsealFor', (arg?: unknown, duration?: string) => actions.unsealFor(arg, duration)),
    command('gitSops.sealFile', (arg?: vscode.Uri, selected?: vscode.Uri[]) => actions.sealFiles(arg, selected)),
    command('gitSops.unsealFile', (arg?: vscode.Uri, selected?: vscode.Uri[]) => actions.unsealFiles(arg, selected)),
    command('gitSops.openDecrypted', (arg?: vscode.Uri) => actions.openDecrypted(arg)),
    command('gitSops.excludeFromLocalHistory', () => history.excludeNow()),
    command('gitSops.showActions', (arg?: unknown) => actions.showActions(arg)),
    command('gitSops.scan', async () => {
      const found = await scanner.scanAll();
      if (found > 0) {
        await vscode.commands.executeCommand('workbench.actions.view.problems');
      } else {
        void vscode.window.showInformationMessage('git-sops: no likely secrets in files it does not protect.');
      }
      return found;
    }),
    command('gitSops.protectFile', async (arg?: vscode.Uri) => {
      const file = arg ? fileUriOf(arg) : vscode.window.activeTextEditor && fileUriOf(vscode.window.activeTextEditor.document.uri);
      const repo = file && repos.repoFor(file);
      if (!file || !repo || !(await actions.protectFile(repo, file))) {
        return false;
      }
      await scanner.scanFiles(repo, [file]);
      return true;
    }),
    command('gitSops.excludeFromScan', (arg?: vscode.Uri) => (arg ? scanner.excludeFromScan(fileUriOf(arg)) : false)),
    command('gitSops.checkForUpdates', () => updates.checkNow()),
    command('gitSops.update', () => updates.update()),
    command('gitSops.refresh', () => repos.refresh()),
    command('gitSops.showOutput', () => log.show()),
  );

  void repos.refresh().then(() => promptIfSealed(vscode.window.activeTextEditor));
  void updates.start();
  return { repos, scanner, updates, refresh: () => repos.refresh() };
}

export function deactivate(): void {}

function updateContextKeys(repos: Repositories): void {
  const sealed: string[] = [];
  const unsealed: string[] = [];
  for (const repo of repos.all()) {
    for (const file of repo.files.values()) {
      if (file.disk === 'ciphertext') {
        sealed.push(file.uri.fsPath);
      } else if (file.disk === 'plaintext') {
        unsealed.push(file.uri.fsPath);
      }
    }
  }
  void vscode.commands.executeCommand('setContext', 'gitSops.active', repos.all().length > 0);
  void vscode.commands.executeCommand('setContext', 'gitSops.sealedFiles', sealed);
  void vscode.commands.executeCommand('setContext', 'gitSops.unsealedFiles', unsealed);
}

type ActionItem = vscode.QuickPickItem & { run?: () => Promise<unknown> };

class Actions {
  constructor(
    private readonly cli: Cli,
    private readonly repos: Repositories,
    private readonly decrypted: DecryptedContent,
    private readonly updates: Updates,
    private readonly log: vscode.LogOutputChannel,
  ) {}

  async seal(arg?: unknown): Promise<boolean> {
    const repo = await this.pickRepo(arg, 'Repository to seal');
    if (!repo || !(await this.saveDirty(repo))) {
      return false;
    }
    return this.run(repo, ['seal'], `sealing ${repo.name}`);
  }

  async unseal(arg?: unknown, duration?: string): Promise<boolean> {
    const repo = await this.pickRepo(arg, 'Repository to unseal');
    if (!repo) {
      return false;
    }
    const args = ['unseal'];
    if (duration !== undefined) {
      if (!isValidDuration(duration)) {
        this.showError(`"${duration}" is not a duration such as 30m, 2h or 1h30m.`);
        return false;
      }
      args.push('--for', duration.trim());
    }
    return this.run(repo, args, `unsealing ${repo.name}`);
  }

  async unsealFor(arg?: unknown, duration?: string): Promise<boolean> {
    const repo = await this.pickRepo(arg, 'Repository to unseal');
    if (!repo) {
      return false;
    }
    const chosen = duration ?? (await this.pickDuration());
    return chosen ? this.unseal(repo.root, chosen) : false;
  }

  sealFiles(arg?: vscode.Uri, selected?: vscode.Uri[]): Promise<boolean> {
    return this.fileCommand('seal', arg, selected);
  }

  unsealFiles(arg?: vscode.Uri, selected?: vscode.Uri[]): Promise<boolean> {
    return this.fileCommand('unseal', arg, selected);
  }

  private async fileCommand(verb: 'seal' | 'unseal', arg?: vscode.Uri, selected?: vscode.Uri[]): Promise<boolean> {
    const targets = (selected?.length ? selected : [arg ?? this.activeFile()]).filter((u): u is vscode.Uri => !!u).map(fileUriOf);
    const files = targets.filter((uri) => this.repos.fileFor(uri));
    if (files.length === 0) {
      void vscode.window.showInformationMessage('git-sops: choose a protected file.');
      return false;
    }
    const repo = this.repos.repoFor(files[0])!;
    const sameRepo = files.filter((uri) => this.repos.repoFor(uri) === repo);
    if (verb === 'seal' && !(await this.saveDirty(repo, sameRepo))) {
      return false;
    }
    const label = sameRepo.length === 1 ? path.basename(sameRepo[0].fsPath) : `${sameRepo.length} files`;
    return this.run(repo, [verb, ...sameRepo.map((uri) => uri.fsPath)], `${verb}ing ${label}`);
  }

  /** Runs `git-sops protect` for a file or folder that holds a likely secret. */
  async protectFile(repo: Repo, file: vscode.Uri): Promise<boolean> {
    if (this.repos.fileFor(file)) {
      void vscode.window.showInformationMessage(`git-sops: ${path.basename(file.fsPath)} is already protected.`);
      return false;
    }
    const rel = path.relative(repo.root.fsPath, file.fsPath).split(path.sep).join('/');
    if (!(await this.run(repo, ['protect', rel], `protecting ${rel}`))) {
      return false;
    }
    void vscode.window.showInformationMessage(
      `git-sops now protects ${rel} and staged the change. If it was committed before, earlier commits still hold its plaintext: change the secret if it was pushed.`,
    );
    return true;
  }

  async openDecrypted(arg?: vscode.Uri): Promise<void> {
    const file = arg ? fileUriOf(arg) : this.activeFile();
    if (!file || !this.repos.fileFor(file)) {
      void vscode.window.showInformationMessage('git-sops: choose a protected file to open decrypted.');
      return;
    }
    let result = await this.decrypted.show(file);
    if ('error' in result && result.locked && (await this.offerUnlock())) {
      result = await this.decrypted.show(file);
    }
    if ('error' in result) {
      if (!result.locked) {
        this.showError(result.error);
      }
      return;
    }
    const uri = decryptedUri(file);
    this.decrypted.prefetch(uri, result.text);
    const open = vscode.workspace.textDocuments.find((d) => d.uri.toString() === uri.toString());
    if (open) {
      this.decrypted.refreshAll();
    }
    const doc = open ?? (await vscode.workspace.openTextDocument(uri));
    await vscode.window.showTextDocument(doc, { preview: true });
  }

  async showActions(arg?: unknown): Promise<void> {
    const repo = await this.pickRepo(arg, 'Repository');
    if (!repo) {
      return;
    }
    const durations = this.durations();
    const items: ActionItem[] = [];
    if (repo.sealed) {
      for (const d of durations) {
        items.push({ label: `$(unlock) Unseal for ${d}`, description: 'then seal again', run: () => this.unseal(repo.root, d) });
      }
      items.push({ label: '$(unlock) Unseal for…', run: () => this.unsealFor(repo.root) });
      items.push({ label: '$(unlock) Unseal until I seal it', description: 'no timer', run: () => this.unseal(repo.root) });
    } else {
      items.push({ label: '$(lock) Seal now', description: 'put ciphertext back in every protected file', run: () => this.seal(repo.root) });
      for (const d of durations) {
        items.push({ label: `$(clock) Seal in ${d}`, description: 'keep plaintext until then', run: () => this.unseal(repo.root, d) });
      }
      items.push({ label: '$(clock) Seal in…', run: () => this.unsealFor(repo.root) });
      if (repo.unsealedUntil) {
        items.push({ label: '$(unlock) Stay unsealed', description: 'cancel the timer', run: () => this.unseal(repo.root) });
      }
    }
    items.push(
      { label: '', kind: vscode.QuickPickItemKind.Separator },
      { label: '$(refresh) Refresh', run: () => this.repos.refresh() },
      { label: '$(output) Show Output', run: async () => this.log.show() },
    );
    const { version, available } = this.updates;
    if (available) {
      items.push({
        label: `$(cloud-download) Update git-sops to ${displayVersion(available.latest)}`,
        description: version && `you have ${version}`,
        run: () => this.updates.update(),
      });
    }
    items.push({ label: '$(sync) Check for Updates', description: version && `git-sops ${version}`, run: () => this.updates.checkNow() });
    const state = repo.sealed ? 'sealed' : repo.unsealedUntil ? `unsealed until ${repo.unsealedUntil.toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' })}` : 'unsealed';
    const picked = await vscode.window.showQuickPick(items, { title: `git-sops: ${repo.name} is ${state}` });
    await picked?.run?.();
  }

  private durations(): string[] {
    return vscode.workspace.getConfiguration('gitSops').get<string[]>('unsealDurations', ['1h', '4h', '8h']).filter(isValidDuration);
  }

  private async pickDuration(): Promise<string | undefined> {
    const custom = 'Custom…';
    const picked = await vscode.window.showQuickPick([...this.durations(), custom], { placeHolder: 'Unseal for how long? The worktree seals itself afterwards.' });
    if (picked !== custom) {
      return picked;
    }
    const typed = await vscode.window.showInputBox({
      prompt: 'Unseal for how long?',
      placeHolder: '30m, 2h, 1h30m',
      validateInput: (v) => (isValidDuration(v) ? undefined : 'Use hours, minutes and seconds, such as 30m, 2h or 1h30m.'),
    });
    return typed?.trim();
  }

  private activeFile(): vscode.Uri | undefined {
    const uri = vscode.window.activeTextEditor?.document.uri;
    return uri && fileUriOf(uri);
  }

  private async pickRepo(arg: unknown, placeHolder: string): Promise<Repo | undefined> {
    if (arg instanceof vscode.Uri || typeof arg === 'string') {
      const uri = typeof arg === 'string' ? vscode.Uri.file(arg) : fileUriOf(arg);
      return this.repos.repoFor(uri) ?? this.noRepo();
    }
    const active = this.activeFile();
    const fromEditor = active && this.repos.repoFor(active);
    if (fromEditor) {
      return fromEditor;
    }
    const all = this.repos.all();
    if (all.length <= 1) {
      return all[0] ?? this.noRepo();
    }
    const picked = await vscode.window.showQuickPick(
      all.map((repo) => ({ label: repo.name, description: repo.root.fsPath, repo })),
      { placeHolder },
    );
    return picked?.repo;
  }

  private noRepo(): undefined {
    void vscode.window.showInformationMessage('git-sops: no repository with protected files is open.');
    return undefined;
  }

  /** Unsaved editors hold plaintext; saving one after a seal would write it back to disk. */
  private async saveDirty(repo: Repo, files?: vscode.Uri[]): Promise<boolean> {
    const wanted = files ? new Set(files.map(pathKey)) : undefined;
    const dirty = vscode.workspace.textDocuments.filter(
      (d) => d.isDirty && d.uri.scheme === 'file' && (wanted ? wanted.has(pathKey(d.uri)) : repo.files.has(pathKey(d.uri))),
    );
    if (dirty.length === 0) {
      return true;
    }
    const choice = await vscode.window.showWarningMessage(
      `${dirty.length} protected file(s) have unsaved changes.`,
      {
        modal: true,
        detail: 'An editor with unsaved changes holds plaintext, and saving it after the seal would write that plaintext back to disk. Save first: git-sops then encrypts the files with your changes.',
      },
      'Save and Seal',
    );
    if (choice !== 'Save and Seal') {
      return false;
    }
    for (const doc of dirty) {
      if (!(await doc.save())) {
        return false;
      }
    }
    return true;
  }

  private async run(repo: Repo, args: string[], title: string, retry = true): Promise<boolean> {
    let result;
    try {
      result = await vscode.window.withProgress({ location: vscode.ProgressLocation.Window, title: `git-sops: ${title}` }, () =>
        this.cli.run(args, repo.root.fsPath, { action: true }),
      );
    } catch (error) {
      this.reportError(error);
      return false;
    }
    if (result.code !== 0) {
      const locked = isLockedKeyError(result.stderr);
      if (locked && retry && (await this.offerUnlock())) {
        return this.run(repo, args, title, false);
      }
      if (!locked) {
        this.showError(errorMessage(result.stderr, result.code));
      }
      await this.afterChange();
      return false;
    }
    const warnings = warningLines(result.stderr);
    if (warnings.length > 0) {
      void vscode.window.showWarningMessage(`git-sops: ${warnings.join(' ')}`);
    }
    await this.afterChange();
    return true;
  }

  private async afterChange(): Promise<void> {
    await this.repos.refresh();
    this.decrypted.refreshAll();
  }

  /** Runs `git-sops key unlock` in a terminal, where it can ask for the passphrase. */
  private async offerUnlock(): Promise<boolean> {
    const choice = await vscode.window.showWarningMessage(
      'git-sops: your age key is passphrase-protected and locked.',
      'Unlock in Terminal',
    );
    if (choice !== 'Unlock in Terminal') {
      return false;
    }
    const terminal = vscode.window.createTerminal({ name: 'git-sops key unlock', shellPath: this.cli.exe, shellArgs: ['key', 'unlock'] });
    terminal.show();
    const unlocked = await new Promise<boolean>((resolve) => {
      const subscription = vscode.window.onDidCloseTerminal((closed) => {
        if (closed === terminal) {
          subscription.dispose();
          resolve(closed.exitStatus?.code === 0);
        }
      });
    });
    if (!unlocked) {
      void vscode.window.showWarningMessage('git-sops: the key is still locked.');
    }
    return unlocked;
  }

  private reportError(error: unknown): void {
    if (error instanceof CliNotFoundError) {
      void vscode.window.showErrorMessage(error.message, 'Open Settings').then((choice) => {
        if (choice) {
          void vscode.commands.executeCommand('workbench.action.openSettings', 'gitSops.path');
        }
      });
      return;
    }
    this.showError(error instanceof Error ? error.message : String(error));
  }

  private showError(message: string): void {
    void vscode.window.showErrorMessage(`git-sops: ${message}`, 'Show Output').then((choice) => {
      if (choice) {
        this.log.show();
      }
    });
  }
}
