#!/usr/bin/env node
import { run } from './run.js';

// A closed pipe (for example `| head`) is not an error worth a stack trace.
process.stdout.on('error', () => {});
process.stderr.on('error', () => {});

let code: number;
try {
  code = await run(
    process.argv.slice(2),
    {
      stdout: (s) => void process.stdout.write(s),
      stderr: (s) => void process.stderr.write(s),
      env: process.env,
      cwd: process.cwd(),
      stdoutIsTTY: process.stdout.isTTY === true,
    },
  );
} catch {
  process.stderr.write('wp-audit: an unexpected error stopped the scan, so there is no report.\n');
  code = 1;
}
process.exitCode = code;
