import * as fs from 'node:fs/promises';
import * as path from 'node:path';
import * as vscode from 'vscode';
import { Cli, CliNotFoundError } from './cli';
import { errorMessage, looksEncrypted, parseStatus, SUPPORTED_SCHEMA_VERSION } from './core';

/** What a protected file holds on disk right now. */
export type DiskState = 'ciphertext' | 'plaintext' | 'missing';

export interface ProtectedFile {
  uri: vscode.Uri;
  /** Repository-relative slash path. */
  rel: string;
  disk: DiskState;
  mtimeMs: number;
  size: number;
}

export interface Repo {
  root: vscode.Uri;
  key: string;
  name: string;
  sealed: boolean;
  unsealedUntil?: Date;
  issues: number;
  files: Map<string, ProtectedFile>;
}

/** A comparable form of a file path: case-insensitive where the file system usually is. */
export function pathKey(uri: vscode.Uri): string {
  return process.platform === 'linux' ? uri.fsPath : uri.fsPath.toLowerCase();
}

/** Files above this size are classified from their first and last 64 KiB. */
const wholeFileLimit = 1024 * 1024;
const edgeBytes = 64 * 1024;

async function readDiskState(fsPath: string, previous?: ProtectedFile): Promise<Omit<ProtectedFile, 'uri' | 'rel'>> {
  let handle: fs.FileHandle | undefined;
  try {
    handle = await fs.open(fsPath, 'r');
    const stat = await handle.stat();
    if (!stat.isFile()) {
      return { disk: 'missing', mtimeMs: 0, size: 0 };
    }
    if (previous && previous.disk !== 'missing' && previous.mtimeMs === stat.mtimeMs && previous.size === stat.size) {
      return { disk: previous.disk, mtimeMs: stat.mtimeMs, size: stat.size };
    }
    let content: Buffer;
    if (stat.size <= wholeFileLimit) {
      content = await handle.readFile();
    } else {
      const head = Buffer.alloc(edgeBytes);
      const tail = Buffer.alloc(edgeBytes);
      await handle.read(head, 0, edgeBytes, 0);
      await handle.read(tail, 0, edgeBytes, stat.size - edgeBytes);
      content = Buffer.concat([head, tail]);
    }
    const disk = looksEncrypted(content) ? 'ciphertext' : 'plaintext';
    content.fill(0); // do not keep plaintext around longer than needed
    return { disk, mtimeMs: stat.mtimeMs, size: stat.size };
  } catch {
    return { disk: 'missing', mtimeMs: 0, size: 0 };
  } finally {
    await handle?.close();
  }
}

/** The Git directory of a worktree: .git itself, or where a linked worktree's .git file points. */
async function gitDirOf(root: string): Promise<string | undefined> {
  const dotgit = path.join(root, '.git');
  try {
    const stat = await fs.stat(dotgit);
    if (stat.isDirectory()) {
      return dotgit;
    }
    const match = /^gitdir:\s*(.+)$/m.exec(await fs.readFile(dotgit, 'utf8'));
    return match ? path.resolve(root, match[1].trim()) : undefined;
  } catch {
    return undefined;
  }
}

/**
 * Tracks the git-sops repositories of the open workspace folders. All state comes from
 * `git-sops status --json --protected`; running it also lets git-sops seal a worktree whose
 * timed unseal has ended, so the extension seals on time while VS Code is open even when the
 * background timer did not run.
 */
export class Repositories implements vscode.Disposable {
  private repos = new Map<string, Repo>();
  private readonly changed = new vscode.EventEmitter<void>();
  private readonly filesChanged = new vscode.EventEmitter<vscode.Uri[] | undefined>();
  /** Fires after every refresh. */
  readonly onDidChange = this.changed.event;
  /** Fires with the protected files whose disk state changed; undefined means all. */
  readonly onDidChangeFiles = this.filesChanged.event;

  cliMissing = false;
  /** A failure that is not "this folder is not a git-sops repository". */
  lastError?: string;

  private running?: Promise<void>;
  private again = false;
  private lastRefresh = 0;
  private readonly stateWatchers = new Map<string, vscode.Disposable>();
  private deadlineTimer?: NodeJS.Timeout;
  private schemaWarned = false;
  private readonly disposables: vscode.Disposable[] = [];

  constructor(
    private readonly cli: Cli,
    private readonly log: vscode.LogOutputChannel,
  ) {
    const policy = vscode.workspace.createFileSystemWatcher('**/{.gitattributes,.sops.yaml}');
    const soon = debounce(() => void this.refresh(), 500);
    this.disposables.push(
      policy,
      policy.onDidChange(soon),
      policy.onDidCreate(soon),
      policy.onDidDelete(soon),
      { dispose: () => soon.cancel() },
      vscode.workspace.onDidChangeWorkspaceFolders(() => void this.refresh()),
      vscode.workspace.onDidSaveTextDocument((doc) => void this.updateFile(doc.uri)),
      vscode.window.onDidChangeWindowState((state) => {
        if (state.focused && Date.now() - this.lastRefresh > 5_000) {
          void this.refresh();
        }
      }),
    );
  }

  all(): Repo[] {
    return [...this.repos.values()];
  }

  repoFor(uri: vscode.Uri): Repo | undefined {
    const key = pathKey(uri.scheme === 'file' ? uri : vscode.Uri.file(uri.path));
    let best: Repo | undefined;
    for (const repo of this.repos.values()) {
      if ((key === repo.key || key.startsWith(repo.key + path.sep)) && (!best || repo.key.length > best.key.length)) {
        best = repo;
      }
    }
    return best;
  }

  fileFor(uri: vscode.Uri): ProtectedFile | undefined {
    if (uri.scheme !== 'file') {
      return undefined;
    }
    return this.repoFor(uri)?.files.get(pathKey(uri));
  }

  /** Reloads every repository. Calls made while one runs share a single follow-up run. */
  refresh(): Promise<void> {
    if (this.running) {
      this.again = true;
      return this.running;
    }
    this.running = (async () => {
      do {
        this.again = false;
        await this.load();
      } while (this.again);
    })().finally(() => {
      this.running = undefined;
    });
    return this.running;
  }

  /** Re-reads one protected file's disk state, for example after it was saved. */
  async updateFile(uri: vscode.Uri): Promise<void> {
    const file = this.fileFor(uri);
    if (!file) {
      return;
    }
    const next = await readDiskState(file.uri.fsPath, file);
    if (next.disk !== file.disk) {
      Object.assign(file, next);
      this.filesChanged.fire([file.uri]);
      this.changed.fire();
    } else {
      Object.assign(file, next);
    }
  }

  private async load(): Promise<void> {
    const next = new Map<string, Repo>();
    let missing = false;
    let failure: string | undefined;
    for (const folder of vscode.workspace.workspaceFolders ?? []) {
      if (folder.uri.scheme !== 'file' || [...next.values()].some((r) => this.contains(r, folder.uri))) {
        continue;
      }
      try {
        const repo = await this.loadFolder(folder.uri.fsPath);
        if (repo && !next.has(repo.key)) {
          next.set(repo.key, repo);
        }
      } catch (error) {
        if (error instanceof CliNotFoundError) {
          missing = true;
          failure = error.message;
          break;
        }
        failure = error instanceof Error ? error.message : String(error);
        this.log.warn(`${folder.name}: ${failure}`);
      }
    }

    const previous = this.repos;
    this.repos = next;
    this.cliMissing = missing;
    this.lastError = failure;
    this.lastRefresh = Date.now();

    this.announceTimedSeals(previous);
    this.filesChanged.fire(this.changedFiles(previous));
    this.watchStateFiles();
    this.scheduleDeadline();
    this.changed.fire();
  }

  private contains(repo: Repo, uri: vscode.Uri): boolean {
    const key = pathKey(uri);
    return key === repo.key || key.startsWith(repo.key + path.sep);
  }

  private async loadFolder(cwd: string): Promise<Repo | undefined> {
    const result = await this.cli.run(['status', '--json', '--protected'], cwd, { timeoutMs: 120_000 });
    if (!result.text.trim()) {
      const message = errorMessage(result.stderr, result.code);
      if (/not a git repository/i.test(message)) {
        return undefined;
      }
      throw new Error(message);
    }
    // status exits with 1 when the index has problems, and still prints its document.
    const status = parseStatus(result.text);
    if (status.schemaVersion !== undefined && status.schemaVersion > SUPPORTED_SCHEMA_VERSION && !this.schemaWarned) {
      this.schemaWarned = true;
      void vscode.window.showWarningMessage(
        `git-sops prints status schema_version ${status.schemaVersion}; this extension knows version ${SUPPORTED_SCHEMA_VERSION}. Update the extension if something looks wrong.`,
      );
    }
    if (status.protectedCount === 0) {
      return undefined;
    }
    const root = vscode.Uri.file(status.root);
    const key = pathKey(root);
    const old = this.repos.get(key);
    const repo: Repo = {
      root,
      key,
      name: path.basename(root.fsPath),
      sealed: status.sealed,
      unsealedUntil: status.unsealedUntil,
      issues: status.issues,
      files: new Map(),
    };
    for (const rel of status.protectedFiles) {
      const uri = vscode.Uri.joinPath(root, ...rel.split('/'));
      const fileKey = pathKey(uri);
      const disk = await readDiskState(uri.fsPath, old?.files.get(fileKey));
      repo.files.set(fileKey, { uri, rel, ...disk });
    }
    return repo;
  }

  private announceTimedSeals(previous: Map<string, Repo>): void {
    for (const [key, before] of previous) {
      const now = this.repos.get(key);
      if (now?.sealed && !before.sealed && before.unsealedUntil && Date.now() >= before.unsealedUntil.getTime()) {
        void vscode.window.showInformationMessage(`git-sops: the timed unseal of ${now.name} ended, and the worktree is sealed again.`);
      }
    }
  }

  private changedFiles(previous: Map<string, Repo>): vscode.Uri[] {
    const changed: vscode.Uri[] = [];
    const before = new Map<string, ProtectedFile>();
    for (const repo of previous.values()) {
      for (const [key, file] of repo.files) {
        before.set(key, file);
      }
    }
    for (const repo of this.repos.values()) {
      for (const [key, file] of repo.files) {
        if (before.get(key)?.disk !== file.disk) {
          changed.push(file.uri);
        }
        before.delete(key);
      }
    }
    for (const file of before.values()) {
      changed.push(file.uri);
    }
    return changed;
  }

  /** Watches each worktree's git-sops state file, so seals and unseals from a terminal show up at once. */
  private watchStateFiles(): void {
    for (const [key, watcher] of this.stateWatchers) {
      if (!this.repos.has(key)) {
        watcher.dispose();
        this.stateWatchers.delete(key);
      }
    }
    for (const repo of this.repos.values()) {
      if (this.stateWatchers.has(repo.key)) {
        continue;
      }
      void (async () => {
        const gitDir = await gitDirOf(repo.root.fsPath);
        const stateDir = gitDir && path.join(gitDir, 'git-sops');
        if (!stateDir || this.stateWatchers.has(repo.key) || !(await exists(stateDir))) {
          return; // the next refresh tries again, once git-sops has created the folder
        }
        const watcher = vscode.workspace.createFileSystemWatcher(new vscode.RelativePattern(vscode.Uri.file(stateDir), 'worktree.json'));
        const soon = debounce(() => void this.refresh(), 300);
        this.stateWatchers.set(
          repo.key,
          vscode.Disposable.from(watcher, watcher.onDidChange(soon), watcher.onDidCreate(soon), { dispose: () => soon.cancel() }),
        );
      })();
    }
  }

  /** Refreshes just after the earliest timed unseal ends; the refresh seals if the timer did not. */
  private scheduleDeadline(): void {
    clearTimeout(this.deadlineTimer);
    const deadlines = this.all()
      .filter((r) => !r.sealed && r.unsealedUntil)
      .map((r) => r.unsealedUntil!.getTime());
    if (deadlines.length === 0) {
      return;
    }
    const delay = Math.max(1_000, Math.min(...deadlines) - Date.now() + 2_000);
    this.deadlineTimer = setTimeout(() => void this.refresh(), Math.min(delay, 60 * 60 * 1000));
  }

  dispose(): void {
    clearTimeout(this.deadlineTimer);
    for (const watcher of this.stateWatchers.values()) {
      watcher.dispose();
    }
    this.disposables.forEach((d) => d.dispose());
    this.changed.dispose();
    this.filesChanged.dispose();
  }
}

async function exists(p: string): Promise<boolean> {
  try {
    await fs.access(p);
    return true;
  } catch {
    return false;
  }
}

export function debounce(fn: () => void, ms: number): (() => void) & { cancel(): void } {
  let timer: NodeJS.Timeout | undefined;
  const run = () => {
    clearTimeout(timer);
    timer = setTimeout(fn, ms);
  };
  return Object.assign(run, { cancel: () => clearTimeout(timer) });
}
