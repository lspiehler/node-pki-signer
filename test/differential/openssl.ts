// Runs the system openssl binary (the one node-openssl-cert2 uses) for fixtures and checks.
import { execFile, spawn } from 'node:child_process';

export function openssl(args: string[], stdin?: string | Uint8Array): Promise<string> {
  return new Promise((resolve, reject) => {
    const child = execFile(
      'openssl',
      args,
      { encoding: 'utf8', maxBuffer: 16 * 1024 * 1024 },
      (err, stdout, stderr) => {
        if (err) {
          reject(new Error(`openssl ${args[0] ?? ''} failed: ${stderr || err.message}`));
        } else {
          resolve(stdout);
        }
      },
    );
    child.stdin?.end(stdin);
  });
}

/** What an openssl run gave: its exit code, standard output and standard error. */
export interface OpenSSLRun {
  code: number | null;
  stdout: Buffer;
  stderr: string;
}

/**
 * openssl with `input` on standard input, as node-openssl-cert2 runs it, whatever its exit code. It runs in its own
 * session, without a terminal to ask a PEM pass phrase on.
 */
export function opensslRun(args: string[], input: string, env?: NodeJS.ProcessEnv): Promise<OpenSSLRun> {
  return new Promise((resolve, reject) => {
    const child = spawn('openssl', args, { env, detached: true, stdio: ['pipe', 'pipe', 'pipe'] });
    const stdout: Buffer[] = [];
    const stderr: Buffer[] = [];
    child.stdout.on('data', (chunk: Buffer) => stdout.push(chunk));
    child.stderr.on('data', (chunk: Buffer) => stderr.push(chunk));
    child.on('error', reject);
    child.on('close', (code) => {
      resolve({ code, stdout: Buffer.concat(stdout), stderr: Buffer.concat(stderr).toString() });
    });
    // openssl stops reading after the object it wants
    child.stdin.on('error', () => undefined);
    child.stdin.end(input);
  });
}
