import * as vscode from 'vscode';
import { Repositories } from './repos';

/** Lock badges on protected files in the Explorer and on editor tabs. */
export class Decorations implements vscode.FileDecorationProvider, vscode.Disposable {
  private readonly emitter = new vscode.EventEmitter<vscode.Uri | vscode.Uri[] | undefined>();
  readonly onDidChangeFileDecorations = this.emitter.event;
  private readonly subscription: vscode.Disposable;

  constructor(private readonly repos: Repositories) {
    this.subscription = repos.onDidChangeFiles((uris) => this.emitter.fire(uris));
  }

  provideFileDecoration(uri: vscode.Uri): vscode.FileDecoration | undefined {
    const file = this.repos.fileFor(uri);
    switch (file?.disk) {
      case 'ciphertext':
        return new vscode.FileDecoration('🔒', 'git-sops: sealed, ciphertext on disk');
      case 'plaintext':
        return new vscode.FileDecoration('🔓', 'git-sops: unsealed, plaintext on disk');
      default:
        return undefined;
    }
  }

  dispose(): void {
    this.subscription.dispose();
    this.emitter.dispose();
  }
}
