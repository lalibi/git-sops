import * as vscode from 'vscode';
import { displayVersion, formatRemaining } from './core';
import { fileUriOf } from './decrypted';
import { Repo, Repositories } from './repos';
import { Updates } from './updates';

/** Shows whether the current repository's worktree is sealed, and how long a timed unseal has left. */
export class StatusBar implements vscode.Disposable {
  private readonly item = vscode.window.createStatusBarItem('gitSops.status', vscode.StatusBarAlignment.Left, 10);
  private readonly tick = setInterval(() => this.render(), 30_000);
  private readonly disposables: vscode.Disposable[] = [];

  constructor(
    private readonly repos: Repositories,
    private readonly updates: Updates,
  ) {
    this.item.name = 'git-sops';
    this.disposables.push(
      this.item,
      repos.onDidChange(() => this.render()),
      updates.onDidChange(() => this.render()),
      vscode.window.onDidChangeActiveTextEditor(() => this.render()),
    );
    this.render();
  }

  /** The repository of the active editor, else the first one. */
  current(): Repo | undefined {
    const active = vscode.window.activeTextEditor?.document.uri;
    return (active && this.repos.repoFor(fileUriOf(active))) || this.repos.all()[0];
  }

  private render(): void {
    const item = this.item;
    if (this.repos.cliMissing) {
      item.text = '$(error) git-sops';
      item.tooltip = `${this.repos.lastError ?? 'git-sops was not found.'}\n\nClick to set gitSops.path.`;
      item.command = { title: 'Open Settings', command: 'workbench.action.openSettings', arguments: ['gitSops.path'] };
      item.backgroundColor = new vscode.ThemeColor('statusBarItem.errorBackground');
      item.show();
      return;
    }
    const repo = this.current();
    if (!repo) {
      if (this.repos.lastError) {
        item.text = '$(warning) git-sops';
        item.tooltip = `git-sops status failed: ${this.repos.lastError}\n\nClick to show the output.`;
        item.command = 'gitSops.showOutput';
        item.backgroundColor = undefined;
        item.show();
      } else {
        item.hide();
      }
      return;
    }

    const prefix = this.repos.all().length > 1 ? `${repo.name}: ` : '';
    const problems = repo.issues > 0 ? ' $(warning)' : '';
    const tooltip = new vscode.MarkdownString(undefined, true);
    tooltip.appendMarkdown(`**git-sops** · ${escape(repo.name)}\n\n`);
    if (repo.sealed) {
      item.text = `$(lock) ${prefix}Sealed${problems}`;
      item.backgroundColor = undefined;
      tooltip.appendMarkdown('Sealed: protected files hold ciphertext on disk.');
    } else if (repo.unsealedUntil) {
      const remaining = formatRemaining(repo.unsealedUntil.getTime() - Date.now());
      item.text = `$(unlock) ${prefix}Unsealed ${remaining}${problems}`;
      item.backgroundColor = undefined;
      tooltip.appendMarkdown(`Unsealed: protected files hold plaintext until ${repo.unsealedUntil.toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' })}, then the worktree seals itself.`);
    } else {
      item.text = `$(unlock) ${prefix}Unsealed${problems}`;
      item.backgroundColor = new vscode.ThemeColor('statusBarItem.warningBackground');
      tooltip.appendMarkdown('Unsealed: protected files hold plaintext until you seal the worktree.');
    }
    const plaintext = [...repo.files.values()].filter((f) => f.disk === 'plaintext').length;
    tooltip.appendMarkdown(`\n\n${repo.files.size} protected file(s), ${plaintext} in plaintext on disk.`);
    if (repo.issues > 0) {
      tooltip.appendMarkdown(`\n\n$(warning) ${repo.issues} index problem(s): run \`git-sops status\` to see them.`);
    }
    tooltip.appendMarkdown('\n\nClick to seal or unseal.');
    const { version, available } = this.updates;
    if (version) {
      tooltip.appendMarkdown(`\n\n---\n\ngit-sops ${escape(version)}`);
      if (available) {
        tooltip.appendMarkdown(` · [$(cloud-download) ${escape(displayVersion(available.latest))} is available](command:gitSops.update "Update git-sops")`);
        tooltip.isTrusted = { enabledCommands: ['gitSops.update'] };
      }
    }
    item.tooltip = tooltip;
    item.command = { title: 'Seal or Unseal', command: 'gitSops.showActions', arguments: [repo.root] };
    item.accessibilityInformation = { label: `git-sops: ${item.text.replace(/\$\([^)]*\)\s*/g, '')}` };
    item.show();
  }

  dispose(): void {
    clearInterval(this.tick);
    this.disposables.forEach((d) => d.dispose());
  }
}

function escape(text: string): string {
  return text.replace(/[\\`*_{}[\]()#+\-.!|<>]/g, '\\$&');
}
