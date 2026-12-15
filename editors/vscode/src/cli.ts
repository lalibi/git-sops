import { execFile } from 'node:child_process';
import * as os from 'node:os';
import * as vscode from 'vscode';

export interface RunResult {
  code: number;
  stdout: Buffer;
  stderr: string;
  /** stdout decoded as UTF-8. */
  text: string;
}

export interface RunOptions {
  /** A command the user asked for: log it, and its output, at info level. */
  action?: boolean;
  /** Never log stdout, which holds plaintext (git-sops show). */
  secretOutput?: boolean;
  timeoutMs?: number;
  /** Run below normal priority, for background work such as scanning. */
  lowPriority?: boolean;
}

export class CliNotFoundError extends Error {
  constructor(readonly exe: string) {
    super(`git-sops was not found (${exe}). Install it, or set gitSops.path to the executable.`);
  }
}

/** Runs the git-sops command line. The extension does all its work through it. */
export class Cli {
  constructor(private readonly log: vscode.LogOutputChannel) {}

  get exe(): string {
    const configured = vscode.workspace.getConfiguration('gitSops').get<string>('path', '').trim();
    return configured || 'git-sops';
  }

  run(args: readonly string[], cwd: string, options: RunOptions = {}): Promise<RunResult> {
    const exe = this.exe;
    const commandLine = `git-sops ${args.join(' ')}`;
    if (options.action) {
      this.log.info(`${commandLine}   (in ${cwd})`);
    } else {
      this.log.trace(`${commandLine}   (in ${cwd})`);
    }
    return new Promise((resolve, reject) => {
      const child = execFile(
        exe,
        [...args],
        {
          cwd,
          encoding: 'buffer',
          windowsHide: true,
          maxBuffer: 256 * 1024 * 1024,
          timeout: options.timeoutMs ?? 0,
          env: { ...process.env, NO_COLOR: '1' },
        },
        (error, stdout, stderrBuffer) => {
          const code = (error as { code?: unknown } | null)?.code;
          if (code === 'ENOENT') {
            reject(new CliNotFoundError(exe));
            return;
          }
          if (error && typeof code !== 'number') {
            reject(error); // killed by the timeout, or could not start
            return;
          }
          const stderr = stderrBuffer.toString('utf8');
          const result: RunResult = {
            code: typeof code === 'number' ? code : 0,
            stdout,
            stderr,
            text: options.secretOutput ? '' : stdout.toString('utf8'),
          };
          if (options.action) {
            if (!options.secretOutput && result.text.trim()) {
              this.log.info(result.text.trimEnd());
            }
            if (stderr.trim()) {
              this.log.info(stderr.trimEnd());
            }
          } else if (stderr.trim()) {
            this.log.trace(stderr.trimEnd());
          }
          if (result.code !== 0) {
            this.log.warn(`${commandLine} exited with code ${result.code}`);
          }
          resolve(result);
        },
      );
      if (options.lowPriority && child.pid !== undefined) {
        try {
          // The Git processes git-sops starts from here on inherit it.
          os.setPriority(child.pid, os.constants.priority.PRIORITY_BELOW_NORMAL);
        } catch {
          // not permitted, or already exited
        }
      }
    });
  }
}
