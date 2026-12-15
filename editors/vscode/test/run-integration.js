// Runs the integration tests in a downloaded copy of VS Code against a throwaway repository.
// Needs Git, SOPS and git-sops: set GIT_SOPS_CLI to the executable, or put it on PATH.
// The repository gets its own age key, so your key is never read or changed.
const { execFileSync } = require('node:child_process');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { runTests } = require('@vscode/test-electron');

async function main() {
  const cli = process.env.GIT_SOPS_CLI ? path.resolve(process.env.GIT_SOPS_CLI) : 'git-sops';
  const work = fs.mkdtempSync(path.join(os.tmpdir(), 'git-sops-vscode-'));
  const repo = path.join(work, 'demo');
  const keyFile = path.join(work, 'age', 'keys.txt');
  const env = { ...process.env, SOPS_AGE_KEY_FILE: keyFile, NO_COLOR: '1' };
  const run = (file, args) => execFileSync(file, args, { cwd: repo, env, stdio: ['ignore', 'pipe', 'pipe'] });

  fs.mkdirSync(path.join(repo, 'secrets'), { recursive: true });
  run('git', ['init', '-q', '-b', 'main']);
  run('git', ['config', 'user.email', 'test@example.invalid']);
  run('git', ['config', 'user.name', 'git-sops test']);
  run('git', ['config', 'core.autocrlf', 'false']);
  fs.writeFileSync(path.join(repo, 'README.md'), '# demo\n');
  run('git', ['add', 'README.md']);
  run('git', ['commit', '-q', '-m', 'init']);
  // SOPS writes JSON with tabs, so this round-trips without a diff.
  fs.writeFileSync(path.join(repo, 'secrets', 'db.json'), '{\n\t"ConnectionStrings": {\n\t\t"Default": "Server=db;Password=hunter2"\n\t}\n}\n');
  fs.writeFileSync(path.join(repo, 'secrets', 'app.env'), 'API_KEY=abc123\n');
  run(cli, ['init', '--protect', 'secrets/', '--commit']);
  // An unprotected, untracked file with a password, for the scan tests.
  fs.mkdirSync(path.join(repo, 'config'));
  fs.writeFileSync(path.join(repo, 'config', 'app.env'), 'LOG_LEVEL=debug\nDB_PASSWORD=hunter22\n');

  const userData = path.join(work, 'user-data');
  fs.mkdirSync(path.join(userData, 'User'), { recursive: true });
  const settings = {
    'gitSops.refreshInterval': 0, // only watchers, commands and deadlines refresh
    'gitSops.promptOnSealedFile': false,
    'gitSops.localHistoryExclusion': 'never',
    'gitSops.checkForUpdates': false, // the tests never ask GitHub
    'security.workspace.trust.enabled': false,
  };
  if (cli !== 'git-sops') {
    settings['gitSops.path'] = cli;
  }
  fs.writeFileSync(path.join(userData, 'User', 'settings.json'), JSON.stringify(settings, null, 2));

  let failed = false;
  try {
    await runTests({
      extensionDevelopmentPath: path.resolve(__dirname, '..'),
      extensionTestsPath: path.resolve(__dirname, '..', 'out', 'test', 'integration', 'index.js'),
      launchArgs: [repo, '--user-data-dir', userData, '--disable-extensions'],
      extensionTestsEnv: { SOPS_AGE_KEY_FILE: keyFile, GIT_SOPS_TEST_REPO: repo, GIT_SOPS_TEST_CLI: cli },
    });
  } catch (error) {
    failed = true;
    console.error(error);
  }
  if (failed || process.env.KEEP_TEST_REPO) {
    console.error(`Test repository kept at ${repo}`);
  } else {
    fs.rmSync(work, { recursive: true, force: true, maxRetries: 5, retryDelay: 500 });
  }
  process.exit(failed ? 1 : 0);
}

main().catch((error) => {
  console.error(error);
  process.exit(1);
});
