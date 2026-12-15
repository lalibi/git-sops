import * as os from 'node:os';
import * as vscode from 'vscode';
import { Cli, CliNotFoundError, RunResult } from './cli';
import { displayVersion, errorMessage, parseUpdateCheck, parseVersion, UpdateCheck } from './core';

const DAY_MS = 24 * 60 * 60 * 1000;
// Global state, shared by every window, so only one of them checks and notifies each day.
const LAST_CHECK = 'gitSops.updates.lastCheck';
const LAST_RESULT = 'gitSops.updates.lastResult';
const SKIPPED = 'gitSops.updates.skipped';

type StoredResult = UpdateCheck & { exe: string };

/** Knows which git-sops version is installed and, once a day, whether a newer release exists. */
export class Updates implements vscode.Disposable {
  /** The installed version as people read it, such as 0.12.0. Undefined until known. */
  version: string | undefined;
  /** The newer release, when the last check found one. */
  available: UpdateCheck | undefined;
  private readonly changed = new vscode.EventEmitter<void>();
  readonly onDidChange = this.changed.event;
  private readonly timer: NodeJS.Timeout;
  private readonly disposables: vscode.Disposable[] = [this.changed];
  /** The executable that has no update --check, because it was released before it. */
  private unsupported: string | undefined;
  private checking: Promise<UpdateCheck | undefined> | undefined;

  constructor(
    private readonly cli: Cli,
    private readonly state: vscode.Memento,
    private readonly log: vscode.LogOutputChannel,
  ) {
    // Hourly: notice an update made outside the editor, and run the daily check when it is due.
    this.timer = setInterval(() => void this.start(), 60 * 60 * 1000);
    this.disposables.push(
      vscode.workspace.onDidChangeConfiguration((e) => {
        if (e.affectsConfiguration('gitSops.path') || e.affectsConfiguration('gitSops.checkForUpdates')) {
          void this.start();
        }
      }),
    );
  }

  /** Reads the installed version, then checks for a newer release if the last check is a day old. */
  async start(): Promise<void> {
    await this.readVersion();
    if (!this.version || !this.enabled()) {
      this.setAvailable(undefined);
      return;
    }
    if (Date.now() - this.state.get<number>(LAST_CHECK, 0) < DAY_MS) {
      // Another window, or an earlier session, checked recently: reuse its answer.
      const last = this.state.get<StoredResult>(LAST_RESULT);
      const sameExecutable = last && last.exe === this.cli.exe && displayVersion(last.installed) === this.version;
      this.setAvailable(last && sameExecutable && last.updateAvailable ? last : undefined);
      return;
    }
    const found = await this.check();
    if (found?.updateAvailable && this.state.get<string>(SKIPPED) !== found.latest) {
      void this.notify(found);
    }
  }

  /** The Check for Updates command: always asks, and always answers. */
  async checkNow(): Promise<void> {
    await this.readVersion();
    const found = await vscode.window.withProgress({ location: vscode.ProgressLocation.Window, title: 'git-sops: checking for updates' }, () =>
      this.check(),
    );
    if (!found) {
      const reason =
        this.unsupported === this.cli.exe
          ? `This git-sops${this.version ? ` (${this.version})` : ''} cannot check for updates. Run git-sops update in a terminal to install the latest release.`
          : 'Could not check for updates. See the output for details.';
      void vscode.window.showWarningMessage(`git-sops: ${reason}`, 'Show Output').then((choice) => choice && this.log.show());
      return;
    }
    if (found.updateAvailable) {
      await this.notify(found);
    } else {
      void vscode.window.showInformationMessage(
        `git-sops ${displayVersion(found.installed)} is up to date. The latest release is ${displayVersion(found.latest)}.`,
      );
    }
  }

  /** Runs git-sops update, which replaces the executable with the latest release. */
  async update(): Promise<boolean> {
    let result: RunResult;
    try {
      result = await vscode.window.withProgress({ location: vscode.ProgressLocation.Notification, title: 'Updating git-sops…' }, () =>
        this.cli.run(['update'], os.homedir(), { action: true, timeoutMs: 10 * 60_000 }),
      );
    } catch (error) {
      this.showError(error instanceof Error ? error.message : String(error));
      return false;
    }
    if (result.code !== 0) {
      this.showError(errorMessage(result.stderr, result.code));
      return false;
    }
    await this.state.update(LAST_RESULT, undefined);
    await this.readVersion();
    this.setAvailable(undefined);
    void vscode.window.showInformationMessage(this.version ? `git-sops ${this.version} is installed.` : 'git-sops is updated.');
    return true;
  }

  dispose(): void {
    clearInterval(this.timer);
    this.disposables.forEach((d) => d.dispose());
  }

  private enabled(): boolean {
    return vscode.workspace.getConfiguration('gitSops').get<boolean>('checkForUpdates', true);
  }

  private async readVersion(): Promise<void> {
    let version: string | undefined;
    try {
      const result = await this.cli.run(['--version'], os.homedir(), { timeoutMs: 30_000 });
      version = result.code === 0 ? parseVersion(result.text) : undefined;
    } catch (error) {
      if (!(error instanceof CliNotFoundError)) {
        this.log.warn(`git-sops --version: ${error instanceof Error ? error.message : String(error)}`);
      }
    }
    version = version && displayVersion(version);
    if (version !== this.version) {
      this.version = version;
      if (version) {
        this.log.info(`git-sops ${version} (${this.cli.exe})`);
      }
      this.changed.fire();
    }
  }

  /** Asks git-sops whether a newer release exists. Undefined when it could not tell. */
  private check(): Promise<UpdateCheck | undefined> {
    this.checking ??= this.runCheck().finally(() => (this.checking = undefined));
    return this.checking;
  }

  private async runCheck(): Promise<UpdateCheck | undefined> {
    const exe = this.cli.exe;
    if (this.unsupported === exe) {
      return undefined;
    }
    let result: RunResult;
    try {
      result = await this.cli.run(['update', '--check', '--json'], os.homedir(), { timeoutMs: 2 * 60_000, lowPriority: true });
    } catch (error) {
      this.log.warn(`git-sops update --check: ${error instanceof Error ? error.message : String(error)}`);
      return undefined;
    }
    if (/unknown flag: --check/.test(result.stderr)) {
      this.unsupported = exe;
      this.log.info('This git-sops has no update --check. Update it once to see new releases here.');
      return undefined;
    }
    let found: UpdateCheck;
    try {
      found = parseUpdateCheck(result.text);
    } catch {
      this.log.warn(`git-sops update --check: ${errorMessage(result.stderr, result.code)}`);
      return undefined; // offline, or GitHub refused: try again within the hour
    }
    await this.state.update(LAST_CHECK, Date.now());
    await this.state.update(LAST_RESULT, { ...found, exe } satisfies StoredResult);
    this.setAvailable(found.updateAvailable ? found : undefined);
    return found;
  }

  private async notify(found: UpdateCheck): Promise<void> {
    const choice = await vscode.window.showInformationMessage(
      `git-sops ${displayVersion(found.latest)} is available. You have ${displayVersion(found.installed)}.`,
      'Update',
      'Release Notes',
      'Skip This Version',
    );
    if (choice === 'Update') {
      await this.update();
    } else if (choice === 'Release Notes' && found.releaseUrl) {
      await vscode.env.openExternal(vscode.Uri.parse(found.releaseUrl));
    } else if (choice === 'Skip This Version') {
      await this.state.update(SKIPPED, found.latest);
    }
  }

  private setAvailable(found: UpdateCheck | undefined): void {
    if (found?.latest === this.available?.latest) {
      return;
    }
    this.available = found;
    void vscode.commands.executeCommand('setContext', 'gitSops.updateAvailable', !!found);
    this.changed.fire();
  }

  private showError(message: string): void {
    void vscode.window.showErrorMessage(`git-sops update failed: ${message}`, 'Show Output').then((choice) => choice && this.log.show());
  }
}
