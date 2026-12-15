// Runs inside VS Code, started by test/run-integration.js against a throwaway repository.
import * as assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import * as fs from 'node:fs';
import * as path from 'node:path';
import * as vscode from 'vscode';
import type { Api } from '../../extension';

const repoPath = process.env.GIT_SOPS_TEST_REPO ?? '';
const cli = process.env.GIT_SOPS_TEST_CLI ?? 'git-sops';
const db = path.join(repoPath, 'secrets', 'db.json');
const appEnv = path.join(repoPath, 'secrets', 'app.env');
const appConfig = path.join(repoPath, 'config', 'app.env');

/** git-sops scan diagnostics on a file. */
const ours = (file: string) => vscode.languages.getDiagnostics(vscode.Uri.file(file)).filter((d) => d.source === 'git-sops');

const encrypted = (file: string) => fs.readFileSync(file, 'utf8').includes('ENC[AES256_GCM,');

async function waitFor(condition: () => boolean, what: string, timeoutMs = 20_000): Promise<void> {
  const end = Date.now() + timeoutMs;
  while (!condition()) {
    if (Date.now() > end) {
      throw new Error(`timed out waiting for ${what}`);
    }
    await new Promise((resolve) => setTimeout(resolve, 250));
  }
}

export async function run(): Promise<void> {
  assert.ok(repoPath, 'GIT_SOPS_TEST_REPO is not set');
  const extension = vscode.extensions.getExtension<Api>('lalibi.git-sops');
  assert.ok(extension, 'extension not found');
  const api = await extension.activate();
  await api.refresh();
  const repo = () => api.repos.all()[0];
  const disk = (file: string) => api.repos.fileFor(vscode.Uri.file(file))?.disk;

  const tests: [string, () => Promise<void>][] = [
    [
      'finds the repository and its protected files',
      async () => {
        assert.equal(api.repos.all().length, 1, api.repos.lastError);
        assert.equal(repo().files.size, 2);
        assert.equal(repo().sealed, false);
        assert.equal(disk(db), 'plaintext');
      },
    ],
    [
      'reads the git-sops version without checking for updates',
      async () => {
        await waitFor(() => api.updates.version !== undefined, 'the git-sops version');
        assert.match(api.updates.version!, /^(\d+\.\d+\.\d+\S*|dev)$/);
        assert.equal(api.updates.available, undefined, 'checkForUpdates is off in the tests');
      },
    ],
    [
      'seals the worktree',
      async () => {
        assert.equal(await vscode.commands.executeCommand('gitSops.seal', repoPath), true);
        assert.ok(encrypted(db) && encrypted(appEnv));
        assert.equal(repo().sealed, true);
        assert.equal(disk(db), 'ciphertext');
      },
    ],
    [
      'opens a read-only decrypted view and leaves the file sealed',
      async () => {
        await vscode.commands.executeCommand('gitSops.openDecrypted', vscode.Uri.file(db));
        const doc = vscode.window.activeTextEditor?.document;
        assert.equal(doc?.uri.scheme, 'git-sops');
        assert.equal(doc?.languageId, 'json');
        assert.match(doc?.getText() ?? '', /Password=hunter2/);
        assert.ok(encrypted(db));
        await vscode.commands.executeCommand('workbench.action.closeActiveEditor');
      },
    ],
    [
      'unseals and seals one file',
      async () => {
        assert.equal(await vscode.commands.executeCommand('gitSops.unsealFile', vscode.Uri.file(db)), true);
        assert.ok(!encrypted(db));
        assert.ok(encrypted(appEnv));
        assert.equal(disk(db), 'plaintext');
        assert.equal(await vscode.commands.executeCommand('gitSops.sealFile', vscode.Uri.file(db)), true);
        assert.ok(encrypted(db));
        assert.equal(disk(db), 'ciphertext');
      },
    ],
    [
      'rejects a duration unseal --for would not accept',
      async () => {
        assert.equal(await vscode.commands.executeCommand('gitSops.unsealFor', repoPath, '5 minutes'), false);
        assert.ok(encrypted(db));
      },
    ],
    [
      'notices a seal state changed from a terminal',
      async () => {
        execFileSync(cli, ['unseal'], { cwd: repoPath, stdio: 'ignore' });
        await waitFor(() => repo()?.sealed === false, 'the extension to see the unseal');
        execFileSync(cli, ['seal'], { cwd: repoPath, stdio: 'ignore' });
        await waitFor(() => repo()?.sealed === true, 'the extension to see the seal');
      },
    ],
    [
      'a timed unseal seals itself again',
      async () => {
        assert.equal(await vscode.commands.executeCommand('gitSops.unsealFor', repoPath, '5s'), true);
        assert.ok(!encrypted(db));
        assert.ok(repo().unsealedUntil);
        await waitFor(() => repo()?.sealed === true && encrypted(db), 'the timed seal', 30_000);
      },
    ],
    [
      'excludes protected files from Local History',
      async () => {
        await vscode.commands.executeCommand('gitSops.excludeFromLocalHistory');
        const folder = vscode.workspace.workspaceFolders![0].uri;
        const exclude = vscode.workspace.getConfiguration('workbench.localHistory', folder).get<Record<string, boolean>>('exclude') ?? {};
        assert.equal(exclude['secrets/db.json'], true);
        assert.equal(exclude['secrets/app.env'], true);
        assert.ok(fs.existsSync(path.join(repoPath, '.vscode', 'settings.json')));
      },
    ],
    [
      'reports a likely secret in an unprotected file',
      async () => {
        await api.scanner.scanRepo(repo());
        const found = ours(appConfig);
        assert.equal(found.length, 1);
        assert.equal(found[0].code, 'generic-secret');
        assert.deepEqual([found[0].range.start.line, found[0].range.start.character, found[0].range.end.character], [1, 12, 20]);
        assert.doesNotMatch(found[0].message, /hunter22/);
        assert.equal(ours(db).length, 0, 'protected files are not scanned');
      },
    ],
    [
      'offers quick fixes and rescans a saved file',
      async () => {
        const uri = vscode.Uri.file(appConfig);
        const doc = await vscode.workspace.openTextDocument(uri); // code actions need a loaded document
        const actions = await vscode.commands.executeCommand<vscode.CodeAction[]>('vscode.executeCodeActionProvider', uri, ours(appConfig)[0].range);
        const titles = actions.map((a) => a.title);
        for (const title of ['Protect app.env with git-sops', 'Allow this value (git-sops:allow-next-line)', "Don't scan app.env (.gitattributes)"]) {
          assert.ok(titles.includes(title), `missing "${title}" in ${JSON.stringify(titles)}`);
        }
        const allow = actions.find((a) => a.title.startsWith('Allow'))!;
        assert.ok(await vscode.workspace.applyEdit(allow.edit!));
        assert.match(doc.getText(), /# git-sops:allow-next-line\r?\nDB_PASSWORD/);
        await doc.save();
        await waitFor(() => ours(appConfig).length === 0, 'the saved file to be rescanned');
        fs.writeFileSync(appConfig, 'LOG_LEVEL=debug\nDB_PASSWORD=hunter22\n');
        await api.scanner.scanFiles(repo(), [uri]);
        assert.equal(ours(appConfig).length, 1);
      },
    ],
    [
      'protects a file from the quick fix',
      async () => {
        assert.equal(await vscode.commands.executeCommand('gitSops.protectFile', vscode.Uri.file(appConfig)), true);
        assert.equal(ours(appConfig).length, 0);
        assert.ok(api.repos.fileFor(vscode.Uri.file(appConfig)), 'app.env is now a protected file');
        assert.match(fs.readFileSync(path.join(repoPath, '.gitattributes'), 'utf8'), /config\/app\.env/);
      },
    ],
    [
      'excludes a file from the scan',
      async () => {
        const other = path.join(repoPath, 'config', 'other.env');
        fs.writeFileSync(other, 'API_TOKEN=q8Lr2mVx\n');
        await api.scanner.scanFiles(repo(), [vscode.Uri.file(other)]);
        assert.equal(ours(other).length, 1);
        assert.equal(await vscode.commands.executeCommand('gitSops.excludeFromScan', vscode.Uri.file(other)), true);
        assert.equal(ours(other).length, 0);
        assert.match(fs.readFileSync(path.join(repoPath, '.gitattributes'), 'utf8'), /^\/config\/other\.env -git-sops-scan$/m);
      },
    ],
  ];

  let failed = 0;
  for (const [name, fn] of tests) {
    try {
      await fn();
      console.log(`  ok    ${name}`);
    } catch (error) {
      failed++;
      console.error(`  FAIL  ${name}\n`, error);
    }
  }
  if (failed > 0) {
    throw new Error(`${failed} of ${tests.length} integration tests failed`);
  }
  console.log(`  ${tests.length} integration tests passed`);
}
