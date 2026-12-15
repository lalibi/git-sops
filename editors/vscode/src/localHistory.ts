import * as path from 'node:path';
import * as vscode from 'vscode';
import { localHistoryPattern } from './core';
import { Repositories } from './repos';

const choiceKey = 'gitSops.localHistory.choice'; // 'accepted' | 'declined'
const addedKey = 'gitSops.localHistory.added'; // folder URI -> patterns this extension added

interface FolderPlan {
  folder: vscode.WorkspaceFolder;
  current: Record<string, unknown>;
  add: string[];
  remove: string[];
  wanted: string[];
}

/**
 * Keeps protected files out of VS Code's Local History, which otherwise stores a copy of a file
 * each time it is saved, plaintext included, under the user data folder. Only patterns this
 * extension added are ever removed again.
 */
export class LocalHistory implements vscode.Disposable {
  private askedThisSession = false;
  private busy = false;
  private readonly subscription: vscode.Disposable;

  constructor(
    private readonly repos: Repositories,
    private readonly state: vscode.Memento,
    private readonly log: vscode.LogOutputChannel,
  ) {
    this.subscription = repos.onDidChange(() => void this.check());
  }

  private mode(): 'ask' | 'always' | 'never' {
    return vscode.workspace.getConfiguration('gitSops').get('localHistoryExclusion', 'ask');
  }

  /** Called after every refresh: applies, offers or ignores the exclusion as configured. */
  async check(): Promise<void> {
    const mode = this.mode();
    if (mode === 'never' || this.busy) {
      return;
    }
    const plans = this.plan().filter((p) => p.add.length > 0 || p.remove.length > 0);
    if (plans.length === 0) {
      return;
    }
    if (mode === 'always' || this.state.get(choiceKey) === 'accepted') {
      await this.apply(plans);
      return;
    }
    if (this.state.get(choiceKey) === 'declined' || this.askedThisSession) {
      return;
    }
    this.askedThisSession = true;
    const count = plans.reduce((n, p) => n + p.add.length, 0);
    const choice = await vscode.window.showWarningMessage(
      `VS Code's Local History keeps a plaintext copy of a protected file each time you save it. Exclude ${count} protected file(s) from Local History? This writes workbench.localHistory.exclude to .vscode/settings.json.`,
      'Exclude',
      'Not Now',
      "Don't Ask Again",
    );
    if (choice === 'Exclude') {
      await this.excludeNow();
    } else if (choice === "Don't Ask Again") {
      await this.state.update(choiceKey, 'declined');
    }
  }

  /** The command: exclude now, and keep the list current from here on in this workspace. */
  async excludeNow(): Promise<number> {
    await this.state.update(choiceKey, 'accepted');
    const plans = this.plan();
    const added = await this.apply(plans.filter((p) => p.add.length > 0 || p.remove.length > 0));
    const total = plans.reduce((n, p) => n + p.wanted.length, 0);
    void vscode.window.showInformationMessage(
      total === 0
        ? 'git-sops: no protected files to exclude, or Local History is turned off.'
        : `git-sops: ${total} protected file(s) are excluded from Local History${added ? ` (${added} added)` : ''}. Copies saved earlier stay: delete them from the Timeline view.`,
    );
    return added;
  }

  private plan(): FolderPlan[] {
    const added = this.state.get<Record<string, string[]>>(addedKey, {});
    const plans: FolderPlan[] = [];
    for (const folder of vscode.workspace.workspaceFolders ?? []) {
      if (folder.uri.scheme !== 'file') {
        continue;
      }
      const config = vscode.workspace.getConfiguration('workbench.localHistory', folder.uri);
      if (config.get<boolean>('enabled') === false) {
        continue;
      }
      const wanted = new Set<string>();
      for (const repo of this.repos.all()) {
        for (const file of repo.files.values()) {
          const rel = path.relative(folder.uri.fsPath, file.uri.fsPath);
          if (rel && !rel.startsWith('..') && !path.isAbsolute(rel)) {
            wanted.add(localHistoryPattern(rel.split(path.sep).join('/')));
          }
        }
      }
      const current = { ...(config.inspect<Record<string, unknown>>('exclude')?.workspaceFolderValue ?? {}) };
      const ours = added[folder.uri.toString()] ?? [];
      plans.push({
        folder,
        current,
        wanted: [...wanted],
        add: [...wanted].filter((p) => current[p] !== true),
        remove: ours.filter((p) => !wanted.has(p) && p in current),
      });
    }
    return plans;
  }

  private async apply(plans: FolderPlan[]): Promise<number> {
    this.busy = true;
    let count = 0;
    try {
      const added = { ...this.state.get<Record<string, string[]>>(addedKey, {}) };
      for (const plan of plans) {
        const value = { ...plan.current };
        plan.remove.forEach((p) => delete value[p]);
        plan.add.forEach((p) => (value[p] = true));
        const config = vscode.workspace.getConfiguration('workbench.localHistory', plan.folder.uri);
        await config.update('exclude', value, vscode.ConfigurationTarget.WorkspaceFolder);
        const folderKey = plan.folder.uri.toString();
        const ours = new Set(added[folderKey] ?? []);
        plan.remove.forEach((p) => ours.delete(p));
        plan.add.forEach((p) => ours.add(p));
        added[folderKey] = [...ours];
        count += plan.add.length;
        this.log.info(`Local History: excluded ${plan.add.length}, removed ${plan.remove.length} pattern(s) in ${plan.folder.name}`);
      }
      await this.state.update(addedKey, added);
    } catch (error) {
      const message = error instanceof Error ? error.message : String(error);
      this.log.error(`Could not update workbench.localHistory.exclude: ${message}`);
      void vscode.window.showErrorMessage(`git-sops could not update workbench.localHistory.exclude: ${message}`);
    } finally {
      this.busy = false;
    }
    return count;
  }

  dispose(): void {
    this.subscription.dispose();
  }
}
