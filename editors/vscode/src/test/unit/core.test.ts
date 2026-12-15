import * as assert from 'node:assert/strict';
import { test } from 'node:test';
import {
  allowNextLineComment,
  displayVersion,
  errorMessage,
  formatRemaining,
  isLockedKeyError,
  isValidDuration,
  localHistoryPattern,
  looksEncrypted,
  parseScan,
  parseStatus,
  parseUpdateCheck,
  parseVersion,
  scanExclusionLine,
  warningLines,
} from '../../core';

test('parseStatus reads the worktree state and protected files', () => {
  const status = parseStatus(
    JSON.stringify({
      schema_version: 1,
      root: 'C:/repo',
      tracked: 5,
      protected: 2,
      issues: 1,
      worktree: { sealed: false, unsealed_until: '2026-12-14T15:00:00Z' },
      files: [
        { path: 'secrets/app.env', protected: true, index: 'encrypted', problem: false },
        { path: 'secrets/db.json', protected: true, index: 'plaintext', problem: true },
        { path: 'README.md', protected: false, index: 'plaintext', problem: false },
      ],
      future_field: { ignored: true },
    }),
  );
  assert.equal(status.schemaVersion, 1);
  assert.equal(status.root, 'C:/repo');
  assert.equal(status.protectedCount, 2);
  assert.equal(status.issues, 1);
  assert.equal(status.sealed, false);
  assert.equal(status.unsealedUntil?.toISOString(), '2026-12-14T15:00:00.000Z');
  assert.deepEqual(status.protectedFiles, ['secrets/app.env', 'secrets/db.json']);
});

test('parseStatus accepts v0.11.0 output without schema_version and an empty file list', () => {
  const status = parseStatus('{"root":"/r","tracked":0,"protected":0,"issues":0,"worktree":{"sealed":true},"files":[]}');
  assert.equal(status.schemaVersion, undefined);
  assert.equal(status.sealed, true);
  assert.equal(status.unsealedUntil, undefined);
  assert.deepEqual(status.protectedFiles, []);
});

test('parseStatus rejects documents it cannot use', () => {
  assert.throws(() => parseStatus('not json'), /did not print a JSON document/);
  assert.throws(() => parseStatus('{"schema_version":1}'), /without root and files/);
});

test('looksEncrypted recognizes SOPS output in every format', () => {
  const json = '{\n\t"Default": "ENC[AES256_GCM,data:g8Dt,iv:ky,tag:fI,type:str]",\n\t"sops": {\n\t\t"mac": "ENC[AES256_GCM,data:x]"\n\t}\n}';
  const dotenv = 'API_KEY=ENC[AES256_GCM,data:wo,iv:E4,tag:m4,type:str]\nsops_mac=ENC[AES256_GCM,data:x]\n';
  const yaml = 'key: ENC[AES256_GCM,data:a,iv:b,tag:c,type:str]\nsops:\n    mac: ENC[AES256_GCM,data:x]\n';
  const ini = '[app]\nkey = ENC[AES256_GCM,data:a]\n[sops]\nmac = ENC[AES256_GCM,data:x]\n';
  for (const text of [json, dotenv, yaml, ini]) {
    assert.equal(looksEncrypted(text), true, text);
    assert.equal(looksEncrypted(Buffer.from(text)), true, text);
  }
  assert.equal(looksEncrypted('{ "ConnectionStrings": { "Default": "Server=db;Password=hunter2" } }'), false);
  assert.equal(looksEncrypted('API_KEY=abc123\n'), false);
  assert.equal(looksEncrypted('Our docs mention ENC[AES256_GCM, values.'), false);
});

test('errorMessage prefers the last git-sops: line', () => {
  const stderr = '[INFO] Repository: C:/repo\ngit-sops: no protected files match nope.txt\n';
  assert.equal(errorMessage(stderr, 1), 'no protected files match nope.txt');
  assert.equal(errorMessage('fatal: something\n', 128), 'fatal: something');
  assert.equal(errorMessage('', 3), 'git-sops exited with code 3');
});

test('isLockedKeyError matches the locked-key message', () => {
  assert.equal(isLockedKeyError("git-sops: the age identity is passphrase-protected and locked; run 'git-sops key unlock'"), true);
  assert.equal(isLockedKeyError('git-sops: no protected files match x'), false);
});

test('warningLines strips the [WARN] prefix', () => {
  const stderr = '[WARN] Left unsealed until the merge conflict is resolved: a.json\n[INFO] other\n';
  assert.deepEqual(warningLines(stderr), ['Left unsealed until the merge conflict is resolved: a.json']);
});

test('isValidDuration accepts what unseal --for accepts', () => {
  for (const ok of ['1h', '30m', '1h30m', '90s', '1.5h', ' 4h ']) {
    assert.equal(isValidDuration(ok), true, ok);
  }
  for (const bad of ['', '0h', '0m0s', '1d', '-1h', 'h', '1 h', '4']) {
    assert.equal(isValidDuration(bad), false, bad);
  }
});

test('formatRemaining rounds up to whole minutes', () => {
  assert.equal(formatRemaining(0), 'now');
  assert.equal(formatRemaining(1), '1m');
  assert.equal(formatRemaining(45 * 60_000), '45m');
  assert.equal(formatRemaining(60 * 60_000), '1h 00m');
  assert.equal(formatRemaining(2 * 60 * 60_000 + 4 * 60_000 + 1), '2h 05m');
});

test('localHistoryPattern neutralizes glob characters', () => {
  assert.equal(localHistoryPattern('secrets/db.json'), 'secrets/db.json');
  assert.equal(localHistoryPattern('a[1]/{x}*?.env'), 'a?1?/?x???.env');
});

test('parseScan reads findings and tolerates missing fields', () => {
  const { root, findings } = parseScan(
    JSON.stringify({
      schema_version: 1,
      root: 'C:/repo',
      scanned: 3,
      protected: 1,
      skipped: 0,
      findings: [
        { path: 'config/app.env', line: 2, column: 13, end_column: 21, rule: 'generic-secret', confidence: 'medium', description: 'Value assigned to DB_PASSWORD', redacted: 'hu******' },
        { path: 'x', line: 1, column: 1 },
        { line: 1 },
      ],
    }),
  );
  assert.equal(root, 'C:/repo');
  assert.equal(findings.length, 2);
  assert.deepEqual(findings[0], { path: 'config/app.env', line: 2, column: 13, endColumn: 21, rule: 'generic-secret', confidence: 'medium', description: 'Value assigned to DB_PASSWORD', redacted: 'hu******' });
  assert.equal(findings[1].endColumn, 1);
  assert.equal(findings[1].confidence, 'medium');
  assert.throws(() => parseScan('{"root":"x"}'), /without root and findings/);
});

test('scanExclusionLine anchors, escapes and quotes paths', () => {
  assert.equal(scanExclusionLine('config/app.env'), '/config/app.env -git-sops-scan');
  assert.equal(scanExclusionLine('a[1]*.env'), '/a\\[1]\\*.env -git-sops-scan');
  assert.equal(scanExclusionLine('my dir/app.env'), '"/my dir/app.env" -git-sops-scan');
});

test('allowNextLineComment follows the language', () => {
  assert.equal(allowNextLineComment('yaml', 'values.yaml'), '# git-sops:allow-next-line');
  assert.equal(allowNextLineComment('plaintext', 'C:\\repo\\.env'), '# git-sops:allow-next-line');
  assert.equal(allowNextLineComment('plaintext', '/repo/config/app.env'), '# git-sops:allow-next-line');
  assert.equal(allowNextLineComment('typescript', 'a.ts'), '// git-sops:allow-next-line');
  assert.equal(allowNextLineComment('xml', 'web.config'), '<!-- git-sops:allow-next-line -->');
  assert.equal(allowNextLineComment('json', 'appsettings.json'), undefined);
  assert.equal(allowNextLineComment('plaintext', 'notes.txt'), undefined);
});

test('parseUpdateCheck reads update --check --json', () => {
  const doc = JSON.stringify({
    schema_version: 1,
    installed: 'v0.12.0',
    latest: 'v0.13.0',
    update_available: true,
    release_url: 'https://github.com/lalibi/git-sops/releases/tag/v0.13.0',
  });
  assert.deepEqual(parseUpdateCheck(doc), {
    installed: 'v0.12.0',
    latest: 'v0.13.0',
    updateAvailable: true,
    releaseUrl: 'https://github.com/lalibi/git-sops/releases/tag/v0.13.0',
  });
  assert.throws(() => parseUpdateCheck('[INFO] not json'), /did not print a JSON document/);
  assert.throws(() => parseUpdateCheck('{"schema_version":1,"latest":"v0.13.0"}'), /without installed/);
});

test('parseVersion and displayVersion read git-sops --version', () => {
  assert.equal(parseVersion('git-sops version 0.12.0\n'), '0.12.0');
  assert.equal(parseVersion('git-sops version 0.12.1-0.20261215095829-b23603778051+dirty\n'), '0.12.1-0.20261215095829-b23603778051+dirty');
  assert.equal(parseVersion('git-sops version dev\n'), 'dev');
  assert.equal(parseVersion('unexpected'), undefined);
  assert.equal(displayVersion('v0.13.0'), '0.13.0');
  assert.equal(displayVersion('0.13.0'), '0.13.0');
  assert.equal(displayVersion('dev'), 'dev');
});
