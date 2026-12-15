import type { LeadRow, Store } from '../db/store.js';

export interface LeadPayload {
  leadId: string;
  submittedAt: string;
  name: string;
  email: string;
  note?: string;
  scan: { id: string; url: string; score: number | null };
  finding: { id: string; title: string; severity: string };
}

/** What the last forward attempt got: the HTTP status code, or `network` for a failure with no answer. Never a body. */
export type LeadStatus = number | 'network';

export interface LeadSink {
  forward(lead: LeadPayload): Promise<boolean>;
  /** Optional: the outcome of the most recent forward attempt, for logs and alerts. */
  lastStatus?(): LeadStatus | undefined;
}

const SEND_TIMEOUT_MS = 10_000;

/** Slack-style escaping of the three control characters. */
function esc(v: string): string {
  return v.replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;');
}

/**
 * The only place the webhook JSON is built. The destination's real contract is
 * not known yet: changing it later means changing this one function.
 * `text` is plain text with `<`, `>` and `&` escaped; `lead` carries the data as JSON values.
 */
export function toWebhookBody(lead: LeadPayload): { text: string; lead: LeadPayload } {
  const score = lead.scan.score === null ? 'n/a' : String(lead.scan.score);
  const parts = [
    `New lead: ${esc(lead.name)} (${esc(lead.email)})`,
    `Site: ${esc(lead.scan.url)} (score ${score})`,
    `Finding: ${esc(lead.finding.title)} [${esc(lead.finding.severity)}]`,
  ];
  if (lead.note) parts.push(`Note: ${esc(lead.note)}`);
  return { text: parts.join('\n'), lead };
}

/** Cuts to at most `max` code points, so a surrogate pair is never split. */
function cut(v: string, max: number): string {
  const chars = Array.from(v);
  return chars.length <= max ? v : chars.slice(0, max).join('');
}

export type LeadWebhookFormat = 'generic' | 'hq';

export interface HqLeadBody {
  name: string;
  email: string;
  company: string;
  phone: string;
  website: string;
  message: string;
  page: string;
  hp: string;
}

/**
 * HQ's inbound lead format (`POST /api/inbound/lead`). Plain text, no escaping (HQ stores text and
 * strips control characters itself). Over-long fields are cut to HQ's limits; never throws.
 */
export function toHqBody(lead: LeadPayload): HqLeadBody {
  const score = lead.scan.score === null ? 'n/a' : String(lead.scan.score);
  const lines = [
    `Finding: ${lead.finding.title}`,
    `Severity: ${lead.finding.severity}`,
    `Score: ${score}`,
    `Scanned URL: ${lead.scan.url}`,
  ];
  if (lead.note) lines.push(`Note: ${lead.note}`);
  return {
    name: cut(lead.name, 200),
    email: lead.email,
    company: '',
    phone: '',
    // Never the scanned URL: a visitor must not attach themselves to a CRM company by scanning its domain.
    // The URL is already a labelled line in `message`.
    website: '',
    message: cut(lines.join('\n'), 5000),
    page: '/wordpress-check',
    hp: '',
  };
}

/**
 * Posts one lead as JSON. Never throws; returns false on a missing URL, any
 * error or a non-2xx answer. The token only ever goes in the request header.
 */
export function createWebhookLeadSink(opts: { url: string | undefined; token?: string; format?: LeadWebhookFormat }, http: typeof fetch = fetch): LeadSink {
  let last: LeadStatus | undefined;
  return {
    lastStatus: () => last,
    async forward(lead) {
      if (!opts.url) return false;
      try {
        const headers: Record<string, string> = { 'content-type': 'application/json' };
        if (opts.token) headers['x-inbound-token'] = opts.token;
        const res = await http(opts.url, {
          method: 'POST',
          headers,
          body: JSON.stringify(opts.format === 'hq' ? toHqBody(lead) : toWebhookBody(lead)),
          signal: AbortSignal.timeout(SEND_TIMEOUT_MS),
          redirect: 'error',
          credentials: 'omit',
        });
        last = res.status;
        return res.status >= 200 && res.status < 300;
      } catch {
        last = 'network';
        return false;
      }
    },
  };
}

export interface MemoryLeadSink extends LeadSink {
  sent: LeadPayload[];
  /** Tests: while true, forward() reports failure and records nothing. */
  fail: boolean;
  /** Tests: the status reported while failing (default `network`). */
  failStatus?: LeadStatus;
}

export function createMemoryLeadSink(): MemoryLeadSink {
  const sink: MemoryLeadSink = {
    sent: [],
    fail: false,
    lastStatus: () => (sink.fail ? (sink.failStatus ?? 'network') : 200),
    async forward(lead) {
      if (sink.fail) return false;
      sink.sent.push(lead);
      return true;
    },
  };
  return sink;
}

/**
 * Only an HQ-side rejection of this specific lead or route is permanent. Everything else (401/403/407
 * wrong token or proxy, 408, 429, other 4xx, 5xx, network errors) is fixable by the operator or transient,
 * so the lead stays pending and keeps being retried.
 */
const PERMANENT_STATUSES: ReadonlySet<number> = new Set([400, 404, 410, 413, 422]);
export function isPermanentStatus(status: LeadStatus | undefined): boolean {
  return typeof status === 'number' && PERMANENT_STATUSES.has(status);
}

const inFlight = new Set<string>();

/**
 * Forwards one stored lead and marks it forwarded on success. The payload is
 * rebuilt from the stored row alone. A lead already being forwarded by an
 * overlapping call in this process is skipped. A crash between a successful
 * forward and markLeadForwarded can send the same lead once more (at-least-once).
 */
export async function forwardStoredLead(store: Store, sink: LeadSink, row: LeadRow): Promise<boolean> {
  if (inFlight.has(row.id)) return false;
  inFlight.add(row.id);
  try {
    // A call that overlapped this one may have finished this lead since the row was read.
    if (!store.pendingLeads().some((r) => r.id === row.id)) return false;
    const payload: LeadPayload = {
      leadId: row.id,
      submittedAt: row.createdAt,
      name: row.name,
      email: row.email,
      ...(row.note !== undefined ? { note: row.note } : {}),
      scan: { id: row.scanId, url: row.scanUrl, score: row.scanScore },
      finding: { id: row.findingId, title: row.findingTitle, severity: row.findingSeverity },
    };
    let ok = false;
    try {
      ok = await sink.forward(payload);
    } catch {
      ok = false;
    }
    if (ok) store.markLeadForwarded(row.id);
    else if (isPermanentStatus(sink.lastStatus?.())) store.markLeadFailed(row.id, sink.lastStatus?.() as number);
    return ok;
  } finally {
    inFlight.delete(row.id);
  }
}

/** Forwards every pending lead (for the scheduler). Returns how many were forwarded. */
export async function retryPendingLeads(store: Store, sink: LeadSink): Promise<number> {
  let done = 0;
  for (const row of store.pendingLeads()) {
    if (await forwardStoredLead(store, sink, row)) done++;
  }
  return done;
}
