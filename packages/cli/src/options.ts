import { parseArgs } from 'node:util';

export interface CliOptions {
  url: string;
  json?: string;
  md?: string;
  html?: string;
  color: boolean;
  speed: boolean;
  psiKey?: string;
  vulnIndex?: string;
  force: boolean;
}

/** Bad command line or bad input from the person running the tool. The message is always safe to print (it never echoes a flag value). */
export class UsageError extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'UsageError';
  }
}

const OPTIONS = {
  json: { type: 'string' },
  md: { type: 'string' },
  html: { type: 'string' },
  'no-color': { type: 'boolean' },
  'no-speed': { type: 'boolean' },
  'psi-key': { type: 'string' },
  'vuln-index': { type: 'string' },
  force: { type: 'boolean' },
  help: { type: 'boolean', short: 'h' },
  version: { type: 'boolean' },
} as const;

/**
 * Strict parsing: an unknown flag, a missing value, no URL or more than one URL is a UsageError.
 * Messages are fixed text; nothing the user typed (a key, for example) is echoed back.
 */
export function parseOptions(argv: string[], env: Record<string, string | undefined>): CliOptions | { help: true } | { version: true } {
  let parsed: ReturnType<typeof parseArgs<{ options: typeof OPTIONS; allowPositionals: true; strict: true }>>;
  try {
    parsed = parseArgs({ args: argv, options: OPTIONS, allowPositionals: true, strict: true });
  } catch {
    throw new UsageError('unknown option or missing value');
  }
  const v = parsed.values;
  if (v.help) return { help: true };
  if (v.version) return { version: true };
  const urls = parsed.positionals;
  if (urls.length === 0) throw new UsageError('give the address of the site to audit');
  if (urls.length > 1) throw new UsageError('give exactly one address');
  const url = urls[0]!;
  if (url.trim() === '') throw new UsageError('give the address of the site to audit');

  const targets = [v.json, v.md, v.html];
  if (targets.some((t) => t === '')) throw new UsageError('an output file name is empty');
  if (targets.filter((t) => t === '-').length > 1) throw new UsageError('only one of --json, --md and --html can write to standard output (-)');

  const psiKey = (v['psi-key'] ?? env.PAGESPEED_API_KEY ?? '').trim();
  const noColor = v['no-color'] === true || (env.NO_COLOR !== undefined && env.NO_COLOR !== '');
  const out: CliOptions = { url, color: !noColor, speed: v['no-speed'] !== true, force: v.force === true };
  if (v.json !== undefined) out.json = v.json;
  if (v.md !== undefined) out.md = v.md;
  if (v.html !== undefined) out.html = v.html;
  if (psiKey !== '') out.psiKey = psiKey;
  if (v['vuln-index'] !== undefined) out.vulnIndex = v['vuln-index'];
  return out;
}
