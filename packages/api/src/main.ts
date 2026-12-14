import { createRuntime, describeStartupFailure } from './runtime.js';

// Thin production entry point: all wiring is in runtime.ts so tests can drive it.
const SHUTDOWN_LIMIT_MS = 30_000;

async function main(): Promise<void> {
  let runtime;
  try {
    runtime = await createRuntime(process.env);
    await runtime.start();
  } catch (e) {
    // Fixed text: variable names, or the error's name and code; never values or error messages.
    process.stderr.write(`${describeStartupFailure(e)}\n`);
    process.exit(1);
  }

  let shuttingDown = false;
  const shutdown = (): void => {
    if (shuttingDown) process.exit(1); // a second signal exits immediately
    shuttingDown = true;
    const timer = setTimeout(() => process.exit(1), SHUTDOWN_LIMIT_MS);
    timer.unref();
    runtime.stop().then(
      () => process.exit(0),
      () => process.exit(1),
    );
  };
  process.on('SIGTERM', shutdown);
  process.on('SIGINT', shutdown);
}

void main();
