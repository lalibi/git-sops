// Helpers without the vscode module, so unit tests run in plain Node.

/** The `schema_version` of `git-sops status --json` this extension understands. */
export const SUPPORTED_SCHEMA_VERSION = 1;

/** What `git-sops status --json --protected` reports, reduced to what the extension uses. */
export interface WorktreeStatus {
  /** Undefined for releases before schema_version existed (v0.11.0 and earlier). */
  schemaVersion?: number;
  /** Repository root as Git prints it, with forward slashes on Windows too. */
  root: string;
  protectedCount: number;
  issues: number;
  sealed: boolean;
  unsealedUntil?: Date;
  /** Repository-relative slash paths of protected files. */
  protectedFiles: string[];
}

type JsonObject = Record<string, unknown>;

function isObject(value: unknown): value is JsonObject {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}

export function parseStatus(stdout: string): WorktreeStatus {
  let doc: unknown;
  try {
    doc = JSON.parse(stdout);
  } catch {
    throw new Error('git-sops status --json did not print a JSON document');
  }
  if (!isObject(doc) || typeof doc.root !== 'string' || !Array.isArray(doc.files)) {
    throw new Error('git-sops status --json printed a document without root and files');
  }
  const worktree = isObject(doc.worktree) ? doc.worktree : {};
  let unsealedUntil: Date | undefined;
  if (typeof worktree.unsealed_until === 'string') {
    const deadline = new Date(worktree.unsealed_until);
    if (!Number.isNaN(deadline.getTime())) {
      unsealedUntil = deadline;
    }
  }
  const protectedFiles = doc.files
    .filter(isObject)
    .filter((f) => f.protected === true && typeof f.path === 'string')
    .map((f) => f.path as string);
  return {
    schemaVersion: typeof doc.schema_version === 'number' ? doc.schema_version : undefined,
    root: doc.root,
    protectedCount: typeof doc.protected === 'number' ? doc.protected : protectedFiles.length,
    issues: typeof doc.issues === 'number' ? doc.issues : 0,
    sealed: worktree.sealed === true,
    unsealedUntil,
    protectedFiles,
  };
}

/**
 * Reports whether file content is SOPS ciphertext. Every SOPS format stores its values and MAC as
 * ENC[AES256_GCM,...] next to a "sops" metadata section, which plaintext configuration does not.
 */
export function looksEncrypted(content: string | Uint8Array): boolean {
  const text = typeof content === 'string' ? content : Buffer.from(content).toString('latin1');
  return text.includes('ENC[AES256_GCM,') && text.includes('sops') && text.includes('mac');
}

function stderrLines(stderr: string): string[] {
  return stderr
    .split(/\r?\n/)
    .map((line) => line.trim())
    .filter((line) => line !== '');
}

/** The error git-sops printed: its last "git-sops:" line, else the last line of stderr. */
export function errorMessage(stderr: string, exitCode: number): string {
  const lines = stderrLines(stderr);
  for (let i = lines.length - 1; i >= 0; i--) {
    if (lines[i].startsWith('git-sops:')) {
      return lines[i].slice('git-sops:'.length).trim();
    }
  }
  return lines.at(-1) ?? `git-sops exited with code ${exitCode}`;
}

/** Whether a command failed because a passphrase-protected age key is locked. */
export function isLockedKeyError(stderr: string): boolean {
  return stderr.includes('git-sops key unlock');
}

/** Warnings from a seal or unseal run, without their "[WARN]" prefix. */
export function warningLines(stderr: string): string[] {
  return stderrLines(stderr)
    .filter((line) => line.startsWith('[WARN]'))
    .map((line) => line.slice('[WARN]'.length).trim());
}

const durationPattern = /^(?:\d+(?:\.\d+)?[hms])+$/;

/** Validates a duration for `git-sops unseal --for`: a positive mix of h, m and s, such as 1h30m. */
export function isValidDuration(value: string): boolean {
  const text = value.trim();
  if (!durationPattern.test(text)) {
    return false;
  }
  return [...text.matchAll(/(\d+(?:\.\d+)?)[hms]/g)].some((m) => Number(m[1]) > 0);
}

/** Time left until a timed unseal ends, rounded up to whole minutes: "2h 05m", "45m". */
export function formatRemaining(ms: number): string {
  if (ms <= 0) {
    return 'now';
  }
  const minutes = Math.ceil(ms / 60_000);
  const hours = Math.floor(minutes / 60);
  const rest = minutes % 60;
  return hours > 0 ? `${hours}h ${String(rest).padStart(2, '0')}m` : `${rest}m`;
}

/** One finding of `git-sops scan --json`. Lines count from 1; columns are UTF-16 units from 1. */
export interface ScanFinding {
  path: string;
  line: number;
  column: number;
  endColumn: number;
  rule: string;
  confidence: 'low' | 'medium' | 'high';
  description: string;
  redacted: string;
}

export interface UpdateCheck {
  installed: string;
  latest: string;
  updateAvailable: boolean;
  releaseUrl: string;
}

/** Parses `git-sops update --check --json`. */
export function parseUpdateCheck(stdout: string): UpdateCheck {
  let doc: unknown;
  try {
    doc = JSON.parse(stdout);
  } catch {
    throw new Error('git-sops update --check --json did not print a JSON document');
  }
  if (!isObject(doc) || typeof doc.installed !== 'string' || typeof doc.latest !== 'string' || typeof doc.update_available !== 'boolean') {
    throw new Error('git-sops update --check --json printed a document without installed, latest and update_available');
  }
  return {
    installed: doc.installed,
    latest: doc.latest,
    updateAvailable: doc.update_available,
    releaseUrl: typeof doc.release_url === 'string' ? doc.release_url : '',
  };
}

/** The version in `git-sops --version` output, such as 0.12.0. */
export function parseVersion(output: string): string | undefined {
  return /\bversion\s+(\S+)/.exec(output)?.[1];
}

/** A version as people read it: 0.12.0 rather than v0.12.0. */
export function displayVersion(version: string): string {
  return version.replace(/^v(?=\d)/, '');
}

export function parseScan(stdout: string): { root: string; findings: ScanFinding[] } {
  let doc: unknown;
  try {
    doc = JSON.parse(stdout);
  } catch {
    throw new Error('git-sops scan --json did not print a JSON document');
  }
  if (!isObject(doc) || typeof doc.root !== 'string' || !Array.isArray(doc.findings)) {
    throw new Error('git-sops scan --json printed a document without root and findings');
  }
  const findings: ScanFinding[] = [];
  for (const f of doc.findings.filter(isObject)) {
    if (typeof f.path !== 'string' || typeof f.line !== 'number' || typeof f.column !== 'number') {
      continue;
    }
    const confidence = f.confidence === 'high' || f.confidence === 'low' ? f.confidence : 'medium';
    findings.push({
      path: f.path,
      line: f.line,
      column: f.column,
      endColumn: typeof f.end_column === 'number' ? f.end_column : f.column,
      rule: typeof f.rule === 'string' ? f.rule : 'secret',
      confidence,
      description: typeof f.description === 'string' ? f.description : 'Likely secret',
      redacted: typeof f.redacted === 'string' ? f.redacted : '',
    });
  }
  return { root: doc.root, findings };
}

/**
 * The .gitattributes line that keeps a file out of `git-sops scan`. The path is anchored at
 * the repository root, glob characters are escaped, and a path with spaces is quoted.
 */
export function scanExclusionLine(relativePath: string): string {
  let pattern = '/' + relativePath.replace(/[\\*?[]/g, '\\$&');
  if (/[\s"]/.test(pattern)) {
    pattern = `"${pattern.replace(/["\\]/g, '\\$&')}"`;
  }
  return `${pattern} -git-sops-scan`;
}

/** A comment holding `git-sops:allow-next-line` in the file's language, if it has comments. */
export function allowNextLineComment(languageId: string, fileName: string): string | undefined {
  const marker = 'git-sops:allow-next-line';
  const hash = ['yaml', 'dotenv', 'properties', 'shellscript', 'python', 'ruby', 'perl', 'powershell', 'toml', 'dockerfile', 'makefile', 'r', 'coffeescript'];
  const slashes = ['javascript', 'typescript', 'javascriptreact', 'typescriptreact', 'go', 'csharp', 'java', 'c', 'cpp', 'rust', 'kotlin', 'swift', 'scala', 'dart', 'php', 'jsonc', 'groovy', 'fsharp'];
  if (hash.includes(languageId) || (languageId === 'plaintext' && /(^|[\\/])\.env(\.[^\\/]*)?$|\.env$/i.test(fileName))) {
    return `# ${marker}`;
  }
  if (slashes.includes(languageId)) {
    return `// ${marker}`;
  }
  if (languageId === 'ini') {
    return `; ${marker}`;
  }
  if (languageId === 'lua' || languageId === 'sql') {
    return `-- ${marker}`;
  }
  if (languageId === 'xml' || languageId === 'html') {
    return `<!-- ${marker} -->`;
  }
  return undefined; // JSON and plain text have no comments: exclude the file instead
}

/**
 * Turns a slash path relative to a workspace folder into a pattern for
 * workbench.localHistory.exclude. Glob characters in file names become "?", which matches them
 * and, at worst, one similarly named file more.
 */
export function localHistoryPattern(relativePath: string): string {
  return relativePath.replace(/[[\]{}*?]/g, '?');
}
