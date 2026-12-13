/** Hard bounds: robots.txt is hostile input. */
const MAX_LINES = 5_000;
const MAX_LINE = 1_000;
const MAX_RULES = 2_000;
const MAX_PATTERN = 300;
const MAX_SITEMAPS = 10;

export interface RobotsRule {
  allow: boolean;
  pattern: string;
}
export interface RobotsGroup {
  agents: string[];
  rules: RobotsRule[];
}
export interface ParsedRobots {
  groups: RobotsGroup[];
  sitemaps: string[];
  /** True when at least one line was a recognised robots directive. */
  hasDirectives: boolean;
}

const DIRECTIVE = /^\s*([A-Za-z][A-Za-z-]*)\s*:\s*(.*)$/;
const KNOWN = new Set(['user-agent', 'allow', 'disallow', 'sitemap', 'crawl-delay', 'host', 'noindex', 'clean-param']);

/** Parses robots.txt text (only the first lines are read). Field names are case-insensitive; `#` starts a comment. */
export function parseRobots(text: string): ParsedRobots {
  const groups: RobotsGroup[] = [];
  const sitemaps: string[] = [];
  let hasDirectives = false;
  let current: RobotsGroup | undefined;
  let collectingAgents = false;
  let rules = 0;
  const lines = text.replace(/^﻿/, '').slice(0, 500_000).split(/\r\n|\r|\n/, MAX_LINES);
  for (const raw of lines) {
    const hash = raw.indexOf('#');
    const line = (hash === -1 ? raw : raw.slice(0, hash)).slice(0, MAX_LINE);
    const m = DIRECTIVE.exec(line);
    if (!m) continue;
    const field = m[1]!.toLowerCase();
    const value = m[2]!.trim();
    if (!KNOWN.has(field)) continue;
    hasDirectives = true;
    if (field === 'sitemap') {
      if (sitemaps.length < MAX_SITEMAPS && value !== '') sitemaps.push(value);
    } else if (field === 'user-agent') {
      if (!collectingAgents || !current) {
        current = { agents: [], rules: [] };
        groups.push(current);
        collectingAgents = true;
      }
      current.agents.push(value.toLowerCase());
    } else if (field === 'allow' || field === 'disallow') {
      collectingAgents = false;
      // Rules before any user-agent line belong to no group and are ignored. An empty Disallow allows everything.
      if (!current || value === '' || rules >= MAX_RULES) continue;
      rules++;
      current.rules.push({ allow: field === 'allow', pattern: value.slice(0, MAX_PATTERN) });
    } else {
      collectingAgents = false;
    }
  }
  return { groups, sitemaps, hasDirectives };
}

/** Pattern match with `*` and a trailing `$`, without regular expressions (no backtracking). */
function matches(pattern: string, path: string): boolean {
  const anchored = pattern.endsWith('$');
  const body = anchored ? pattern.slice(0, -1) : pattern;
  const parts = body.split('*');
  const first = parts[0]!;
  if (!path.startsWith(first)) return false;
  let pos = first.length;
  if (parts.length === 1) return anchored ? path.length === first.length : true;
  for (let i = 1; i < parts.length; i++) {
    const part = parts[i]!;
    const last = i === parts.length - 1;
    if (last && anchored) {
      return path.length - part.length >= pos && path.endsWith(part);
    }
    const at = path.indexOf(part, pos);
    if (at === -1) return false;
    pos = at + part.length;
  }
  return true;
}

export interface RobotsMatch {
  verdict: 'allowed' | 'blocked';
  /** The deciding rule as written ("Disallow: /blog/"), when a rule matched. */
  rule?: string;
}

/**
 * Whether `path` is crawlable for the bot: the group naming that bot ('googlebot') is used when there is one,
 * else the `*` group (groups with the same name merge). The longest matching pattern wins and Allow wins a tie.
 * No applicable group or rule: allowed.
 */
export function matchRobots(robots: ParsedRobots, path: string, bot: 'googlebot' | '*'): RobotsMatch {
  const named = robots.groups.filter((g) => g.agents.includes(bot));
  const applicable = bot === 'googlebot' && named.length === 0 ? robots.groups.filter((g) => g.agents.includes('*')) : named;
  let best: { len: number; rule: RobotsRule } | undefined;
  for (const g of applicable) {
    for (const r of g.rules) {
      if (!matches(r.pattern, path)) continue;
      const len = r.pattern.length;
      if (!best || len > best.len || (len === best.len && r.allow && !best.rule.allow)) best = { len, rule: r };
    }
  }
  if (!best) return { verdict: 'allowed' };
  return { verdict: best.rule.allow ? 'allowed' : 'blocked', rule: `${best.rule.allow ? 'Allow' : 'Disallow'}: ${best.rule.pattern}` };
}

export function evaluateRobots(robots: ParsedRobots, path: string, bot: 'googlebot' | '*'): 'allowed' | 'blocked' {
  return matchRobots(robots, path, bot).verdict;
}

export type RobotsState = 'file' | 'missing' | 'unknown';

/**
 * Whether the answer is a robots file. A catch-all HTML page, a 404 or an answer with no robots directive is not
 * ('missing'); 401/403, status 0 and other unexpected statuses are 'unknown'. Classified in memory only.
 */
export function classifyRobots(a: { status: number; body: string }): { state: RobotsState; parsed: ParsedRobots } {
  const empty: ParsedRobots = { groups: [], sitemaps: [], hasDirectives: false };
  const unknownStatus = a.status === 0 || a.status === 401 || a.status === 403 || a.status === 429 || a.status >= 500;
  if (unknownStatus) return { state: 'unknown', parsed: empty };
  if (a.status !== 200) return { state: 'missing', parsed: empty };
  const head = a.body.slice(0, 2000).trimStart().toLowerCase();
  if (/^<(?:!doctype|html|head|body|\?xml|\w+[\s>])/.test(head)) return { state: 'missing', parsed: empty };
  const parsed = parseRobots(a.body);
  if (!parsed.hasDirectives) {
    // An empty or comments-only file is a valid robots.txt that allows everything; other text is not a robots file.
    const bare = a.body.replace(/^\uFEFF/, '').split(/\r\n|\r|\n/).map((l) => l.replace(/#.*/, '').trim()).join('');
    return bare === '' ? { state: 'file', parsed: empty } : { state: 'missing', parsed: empty };
  }
  return { state: 'file', parsed };
}
