import { execFile } from 'node:child_process';

export function run(command, args, { timeoutMs = 120_000 } = {}) {
  return new Promise((resolve) => {
    execFile(command, args, { timeout: timeoutMs, maxBuffer: 256 * 1024 * 1024 }, (error, stdout, stderr) => {
      if (!error) return resolve({ ok: true, stdout, stderr });

      let failure;
      if (error.killed) failure = `timed out after ${timeoutMs / 1000}s`;
      else if (typeof error.code === 'string') failure = `could not start ${command} (${error.code})`;
      else failure = `${command} exited with code ${error.code}`;

      resolve({ ok: false, failure, stdout, stderr });
    });
  });
}
