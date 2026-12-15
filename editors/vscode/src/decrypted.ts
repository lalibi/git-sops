import * as path from 'node:path';
import * as vscode from 'vscode';
import { Cli } from './cli';
import { errorMessage, isLockedKeyError } from './core';
import { pathKey, Repositories } from './repos';

/** Read-only documents that show `git-sops show` output: plaintext in memory, never on disk. */
export const decryptedScheme = 'git-sops';

export function decryptedUri(file: vscode.Uri): vscode.Uri {
  return file.with({ scheme: decryptedScheme });
}

export function fileUriOf(uri: vscode.Uri): vscode.Uri {
  return uri.scheme === decryptedScheme ? uri.with({ scheme: 'file' }) : uri;
}

export type ShowResult = { text: string } | { error: string; locked: boolean; binary?: boolean };

export class DecryptedContent implements vscode.TextDocumentContentProvider, vscode.Disposable {
  private readonly emitter = new vscode.EventEmitter<vscode.Uri>();
  readonly onDidChange = this.emitter.event;
  /** Text fetched by a command just before it opens the document, so it is decrypted once. */
  private readonly prefetched = new Map<string, string>();
  private readonly disposables: vscode.Disposable[] = [];

  constructor(
    private readonly cli: Cli,
    private readonly repos: Repositories,
  ) {
    this.disposables.push(
      this.emitter,
      vscode.workspace.onDidSaveTextDocument((doc) => this.refreshFile(doc.uri)),
      vscode.workspace.onDidCloseTextDocument((doc) => this.prefetched.delete(doc.uri.toString())),
    );
  }

  async show(file: vscode.Uri): Promise<ShowResult> {
    const cwd = this.repos.repoFor(file)?.root.fsPath ?? path.dirname(file.fsPath);
    const result = await this.cli.run(['show', file.fsPath], cwd, { secretOutput: true });
    if (result.code !== 0) {
      return { error: errorMessage(result.stderr, result.code), locked: isLockedKeyError(result.stderr) };
    }
    if (result.stdout.subarray(0, 8192).includes(0)) {
      result.stdout.fill(0);
      return { error: `${path.basename(file.fsPath)} is binary, so VS Code cannot show it as text.`, locked: false, binary: true };
    }
    const text = result.stdout.toString('utf8').replace(/^\uFEFF/, '');
    result.stdout.fill(0);
    return { text };
  }

  /** Remembers decrypted text for the next provideTextDocumentContent call on this document. */
  prefetch(uri: vscode.Uri, text: string): void {
    this.prefetched.set(uri.toString(), text);
  }

  async provideTextDocumentContent(uri: vscode.Uri): Promise<string> {
    const key = uri.toString();
    const ready = this.prefetched.get(key);
    if (ready !== undefined) {
      this.prefetched.delete(key);
      return ready;
    }
    const result = await this.show(fileUriOf(uri));
    if ('text' in result) {
      return result.text;
    }
    return `git-sops could not decrypt this file: ${result.error}\n`;
  }

  /** Re-reads every open decrypted document, for example after a seal or unseal. */
  refreshAll(): void {
    for (const doc of vscode.workspace.textDocuments) {
      if (doc.uri.scheme === decryptedScheme) {
        this.emitter.fire(doc.uri);
      }
    }
  }

  private refreshFile(saved: vscode.Uri): void {
    if (saved.scheme !== 'file') {
      return;
    }
    const key = pathKey(saved);
    for (const doc of vscode.workspace.textDocuments) {
      if (doc.uri.scheme === decryptedScheme && pathKey(fileUriOf(doc.uri)) === key) {
        this.emitter.fire(doc.uri);
      }
    }
  }

  dispose(): void {
    this.prefetched.clear();
    this.disposables.forEach((d) => d.dispose());
  }
}
