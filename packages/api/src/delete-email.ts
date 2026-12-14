import { pathToFileURL } from 'node:url';
import { join } from 'node:path';
import { existsSync } from 'node:fs';
import { loadConfig } from './config.js';
import { openStore } from './db/store.js';
import { emailHash } from './security/hash.js';

/**
 * Operator's delete-on-request path. Reads the same environment variables as the service
 * (HASH_SECRET, DATA_DIR, plus the other required ones that loadConfig validates).
 * Deletes the scans (and their report links) that address asked for, its email requests and its leads.
 * Prints only counts, never the address. Returns the exit code.
 */
export async function runDeleteEmail(argv: string[], env: Record<string, string | undefined>, print: (line: string) => void): Promise<number> {
  const address = argv[0];
  if (argv.length !== 1 || address === undefined || address.trim() === '') {
    print('usage: delete-email <address>');
    return 2;
  }
  let config;
  try {
    config = loadConfig(env);
  } catch {
    print('configuration is invalid (see the service environment)');
    return 2;
  }
  const file = join(config.dataDir, 'wp-audit.db');
  if (!existsSync(file)) {
    print('database not found');
    return 2;
  }
  const store = openStore(file);
  try {
    const r = store.deleteByEmailHash(emailHash(config.secrets.hashSecret, address));
    print(`deleted: scans: ${r.scans}, email requests: ${r.emailRequests}, leads: ${r.leads}`);
    return 0;
  } finally {
    store.close();
  }
}

if (process.argv[1] !== undefined && import.meta.url === pathToFileURL(process.argv[1]).href) {
  runDeleteEmail(process.argv.slice(2), process.env, (l) => process.stdout.write(`${l}\n`)).then(
    (code) => process.exit(code),
    () => process.exit(1),
  );
}
