import { randomBytes } from 'node:crypto';
import { rename, unlink, writeFile as fsWriteFile } from 'node:fs/promises';
import { homedir } from 'node:os';
import { dirname, isAbsolute, join, resolve } from 'node:path';
import {
  createPageSpeedClient,
  createWpOrgClient,
  CTA_URL,
  normalizeTarget,
  renderHtml,
  renderMarkdown,
  renderText,
  runAudit,
  sanitizeText,
  TargetError,
  TOOL_VERSION,
  type CheckGroup,
  type PageSpeedClient,
  type AuditOptions,
  type ProgressEvent,
  type Report,
  type SafeFetcher,
  type TlsProbe,
  type WpOrgClient,
} from '@absoftware/wp-audit-core';
import { parseOptions, UsageError, type CliOptions } from './options.js';
import { resolveVulnIndex } from './vuln-source.js';

export interface CliIo {
  stdout(s: string): void;
  stderr(s: string): void;
  env: Record<string, string | undefined>;
  cwd: string;
  now?: () => Date;
  /** Replaces the default writer (temp file + rename). */
  writeFile?(path: string, data: string): Promise<void>;
  /** Colour is only used when this is true (and --no-color / NO_COLOR are absent). */
  stdoutIsTTY?: boolean;
}

export interface CliDeps {
  fetcher?: SafeFetcher;
  wporg?: WpOrgClient;
  pageSpeed?: PageSpeedClient;
  tls?: TlsProbe;
  http?: typeof fetch;
  /** Tests only: shortens the scan time limits. */
  timeouts?: AuditOptions['timeouts'];
}

const CONSENT = 'By continuing you confirm: I own this site or have permission to test it.';
const CTA = { text: 'Want these fixed for you?', url: CTA_URL };
const UNEXPECTED = 'wp-audit: an unexpected error stopped the scan, so there is no report. Run it again; if it keeps happening, please report it on the project page.\n';

/**
 * UNSUPPORTED, for this project's own tests only: 'host:port' entries (comma separated) exempt from the address guard,
 * so the end-to-end test can scan a loopback server. No command line flag can set it.
 */
const TEST_ONLY_ALLOW = 'WP_AUDIT_TEST_ONLY_ALLOW_HOSTPORT';
/** UNSUPPORTED, tests only: every call to wordpress.org, Google and Wordfence fails at once, so a test makes no network call outside its own server. */
const TEST_ONLY_OFFLINE = 'WP_AUDIT_TEST_ONLY_OFFLINE';

const HELP = `wp-audit: audit a WordPress site from the outside.

Usage: wp-audit <url> [options]

  <url>                     the site to audit, for example https://example.com (https is assumed without a scheme)

Options:
  --json <file>             also write the report as JSON ("-" = standard output, which turns the terminal report off)
  --md <file>               also write the report as Markdown ("-" = standard output)
  --html <file>             also write the report as a single HTML file ("-" = standard output)
  --no-color                no colour in the terminal report (also off when NO_COLOR is set or output is not a terminal)
  --no-speed                skip the PageSpeed checks (nothing is sent to Google)
  --psi-key <key>           your PageSpeed Insights key (prefer the PAGESPEED_API_KEY variable: command line arguments are
                            visible to other users of this machine)
  --vuln-index <file|url>   vulnerability index to use: a file or an https address
  --force                   run the WordPress checks even if the address does not look like WordPress
  -h, --help                show this help
  --version                 show the version

Environment:
  PAGESPEED_API_KEY         your PageSpeed Insights key (--psi-key wins)
  WORDFENCE_API_KEY         your Wordfence Intelligence key: downloads the vulnerability feed and caches the index for 24 hours
  XDG_CACHE_HOME            cache location (default ~/.cache); the index is kept in <cache>/wp-audit/vuln-index.json
  NO_COLOR                  turn colour off

Exit codes:
  0  the audit completed
  1  unexpected internal error
  2  usage or input error (message on standard error)
  3  not auditable (not WordPress, blocked, unreachable or redirected elsewhere); the report is still printed

Only scan sites you own or have permission to test.
`;

/** Site-derived or user-derived text printed by the CLI itself: control characters stripped, one line. */
function clean(s: unknown, max = 300): string {
  const t = sanitizeText(typeof s === 'string' ? s : String(s ?? '')).replace(/\s+/g, ' ').trim();
  return t.length > max ? `${t.slice(0, max)}...` : t;
}

async function defaultWriteFile(path: string, data: string): Promise<void> {
  // Temp file next to the target, then rename: a failure leaves no half-written report, and a symbolic link at the
  // target path is replaced, never written through.
  const tmp = join(dirname(path), `.wp-audit-${process.pid}-${randomBytes(6).toString('hex')}.tmp`);
  try {
    await fsWriteFile(tmp, data, { flag: 'wx' });
    await rename(tmp, path);
  } catch (e) {
    await unlink(tmp).catch(() => {});
    throw e;
  }
}

function parseAllowlist(env: Record<string, string | undefined>): string[] {
  const raw = env[TEST_ONLY_ALLOW];
  if (raw === undefined || raw.trim() === '') return [];
  const entries = raw.split(',').map((s) => s.trim());
  if (!entries.every((e) => /^[a-z0-9.[\]:-]+:\d{1,5}$/i.test(e))) throw new UsageError(`${TEST_ONLY_ALLOW} is malformed (expected host:port, comma separated)`);
  return entries.map((e) => e.toLowerCase());
}

function cacheDirFor(env: Record<string, string | undefined>): string {
  const xdg = env.XDG_CACHE_HOME;
  const base = xdg !== undefined && xdg !== '' && isAbsolute(xdg) ? xdg : join(env.HOME || env.USERPROFILE || homedir(), '.cache');
  return join(base, 'wp-audit');
}

const NOT_AUDITABLE = /^(access\.|detect\.wordpress$|scan\.failed$)/;
function notAuditable(report: Report): boolean {
  // scan.time / scan.incomplete count only when they left the report without a score (a scored but incomplete scan exits 0).
  const unscored = report.score.value === null && report.couldntTell.some((c) => c.group === 'general' && /^scan\.(time|incomplete)$/.test(c.checkId));
  return unscored || report.couldntTell.some((c) => c.group === 'general' && NOT_AUDITABLE.test(c.checkId));
}

const STAGE_LINES: Record<string, string> = {
  fetching: 'Fetching the homepage...',
  detecting: 'Detecting WordPress, plugins and theme...',
  checking: 'Running checks...',
  scoring: 'Scoring...',
};

export async function run(argv: string[], io: CliIo, deps: CliDeps = {}): Promise<number> {
  try {
    return await runInner(argv, io, deps);
  } catch {
    // Fixed text only: nothing from the failure (it could carry a path or a key) is printed.
    try {
      io.stderr(UNEXPECTED);
    } catch {
      /* nothing more can be done */
    }
    return 1;
  }
}

async function runInner(argv: string[], io: CliIo, deps: CliDeps): Promise<number> {
  const err = (s: string): void => io.stderr(`${s}\n`);
  const usage = (message: string): number => {
    err(`wp-audit: ${clean(message, 500)}`);
    err('Try: wp-audit --help');
    return 2;
  };

  let opts: CliOptions;
  let allow: string[];
  try {
    const parsed = parseOptions(argv, io.env);
    if ('help' in parsed) {
      io.stdout(HELP);
      return 0;
    }
    if ('version' in parsed) {
      io.stdout(`${TOOL_VERSION}\n`);
      return 0;
    }
    opts = parsed;
    allow = parseAllowlist(io.env);
  } catch (e) {
    if (e instanceof UsageError) return usage(e.message);
    throw e;
  }

  let target;
  try {
    target = normalizeTarget(opts.url, { unsafeTestAllowlist: allow });
  } catch (e) {
    if (e instanceof TargetError) return usage(e.message); // derived from the user's own input; the raw cause is never printed
    throw e;
  }

  err(`Scanning ${clean(target.url.href)}. ${CONSENT}`);
  if (allow.length > 0) err(`Note: ${TEST_ONLY_ALLOW} is set: the address guard is relaxed for ${clean(allow.join(', '))}. This is for tests only.`);

  const offline = io.env[TEST_ONLY_OFFLINE] === '1';
  if (offline) err(`Note: ${TEST_ONLY_OFFLINE} is set: requests to wordpress.org, Wordfence and Google PageSpeed are made to fail. This is for tests only, never for real scans.`);
  const http: typeof fetch | undefined = deps.http ?? (offline ? (async () => Promise.reject(new TypeError('offline'))) as typeof fetch : undefined);
  const now = io.now?.() ?? new Date();

  // Vulnerability data first: a bad --vuln-index is the person's mistake and must not cost a scan.
  const vulnArg = opts.vulnIndex !== undefined && !/^[a-z][a-z0-9+.-]*:\/\//i.test(opts.vulnIndex) ? resolve(io.cwd, opts.vulnIndex) : opts.vulnIndex;
  if (opts.vulnIndex !== undefined || (io.env.WORDFENCE_API_KEY ?? '').trim() !== '') err('Loading vulnerability data...');
  let vuln;
  try {
    vuln = await resolveVulnIndex({ vulnIndex: vulnArg, env: io.env, cacheDir: cacheDirFor(io.env), now, http });
  } catch (e) {
    if (e instanceof UsageError) return usage(e.message);
    throw e;
  }
  if (vuln.note) err(`Note: ${clean(vuln.note, 600)}`);

  let groups: CheckGroup[] | undefined;
  let pageSpeed: PageSpeedClient | undefined;
  if (!opts.speed) {
    groups = ['security', 'search', 'upkeep'];
    err('Note: speed checks skipped (--no-speed); nothing is sent to Google.');
  } else {
    pageSpeed = deps.pageSpeed ?? createPageSpeedClient({ apiKey: opts.psiKey, http });
    if (opts.psiKey === undefined) {
      err('Note: no PageSpeed key (set PAGESPEED_API_KEY or use --psi-key): the speed checks use Google\'s keyless quota and may report "couldn\'t tell" when it is busy.');
    }
  }

  const onProgress = (e: ProgressEvent): void => {
    if (e.type === 'stage') err(STAGE_LINES[e.stage] ?? '');
  };

  let report: Report;
  try {
    report = await runAudit(opts.url, {
      fetcher: deps.fetcher,
      data: { wporg: deps.wporg ?? createWpOrgClient({ http }), pageSpeed, vulnIndex: vuln.index },
      tls: deps.tls,
      groups,
      force: opts.force,
      timeouts: deps.timeouts,
      now,
      onProgress,
      unsafeTestAllowlist: allow,
    });
  } catch (e) {
    if (e instanceof TargetError) return usage(e.message);
    throw e;
  }

  // Every output is the same Report; rendering sanitises all site-derived text.
  const colour = opts.color && io.stdoutIsTTY === true;
  const outputs: { flag: string; path: string | undefined; render: () => string }[] = [
    { flag: '--json', path: opts.json, render: () => `${JSON.stringify(report, null, 2)}\n` },
    { flag: '--md', path: opts.md, render: () => renderMarkdown(report, { cta: CTA }) },
    { flag: '--html', path: opts.html, render: () => renderHtml(report, { cta: CTA }) },
  ];
  const toStdout = outputs.filter((o) => o.path === '-');
  if (toStdout.length === 0) io.stdout(renderText(report, { cta: CTA, color: colour }));
  else for (const o of toStdout) io.stdout(o.render());

  const write = io.writeFile ?? defaultWriteFile;
  let writeFailed = false;
  for (const o of outputs) {
    if (o.path === undefined || o.path === '-') continue;
    try {
      await write(resolve(io.cwd, o.path), o.render());
    } catch (e) {
      writeFailed = true;
      const code = typeof (e as { code?: unknown })?.code === 'string' ? ` (${clean((e as { code: string }).code, 20)})` : '';
      err(`wp-audit: Could not write ${o.flag} file ${clean(o.path, 200)}${code}.`);
    }
  }
  if (writeFailed) return 2;
  return notAuditable(report) ? 3 : 0;
}
