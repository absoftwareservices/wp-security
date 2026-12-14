import { EXPLAINER_URL } from '@absoftware/wp-audit-core';
import type { Config } from '../config.js';
import type { Store, EmailRow } from '../db/store.js';
import { hashToken, randomToken } from '../security/hash.js';

export interface MailMessage {
  to: string;
  subject: string;
  text: string;
}

export interface Mailer {
  send(msg: MailMessage): Promise<'sent' | 'failed'>;
}

export const RESEND_URL = 'https://api.resend.com/emails';
const SEND_TIMEOUT_MS = 10_000;

/**
 * Sends through Resend. Never throws and never logs: the address and the key
 * must not reach any log, and the key appears only in the authorization header.
 */
export function createResendMailer(opts: { apiKey: string; from: string; http?: typeof fetch }): Mailer {
  const http = opts.http ?? fetch;
  return {
    async send(msg) {
      try {
        const res = await http(RESEND_URL, {
          method: 'POST',
          headers: { authorization: `Bearer ${opts.apiKey}`, 'content-type': 'application/json' },
          body: JSON.stringify({ from: opts.from, to: [msg.to], subject: msg.subject, text: msg.text }),
          signal: AbortSignal.timeout(SEND_TIMEOUT_MS),
          redirect: 'error',
        });
        return res.status >= 200 && res.status < 300 ? 'sent' : 'failed';
      } catch {
        return 'failed';
      }
    },
  };
}

export function createMemoryMailer(): Mailer & { sent: MailMessage[]; failing: boolean } {
  const mailer = {
    sent: [] as MailMessage[],
    failing: false,
    async send(msg: MailMessage) {
      if (mailer.failing) return 'failed' as const;
      mailer.sent.push({ ...msg });
      return 'sent' as const;
    },
  };
  return mailer;
}

/** Plain text only: no HTML, no tracking, no links except the report and the explainer page. */
export function buildReportEmail(a: { baseUrl: string; token: string; mailFrom: string }): { subject: string; text: string } {
  const link = `${a.baseUrl.replace(/\/+$/, '')}/report/${a.token}`;
  const text = [
    'Hello,',
    '',
    'You asked for the full report from the WordPress audit. It is a read-only check of the public side of a WordPress site: it lists what the check found, what it could not tell, and how to fix each item.',
    '',
    `Your report: ${link}`,
    '',
    `What the audit does and does not look at: ${EXPLAINER_URL}`,
    '',
    'The report link is private to you and stays available for 30 days after the scan, then it is deleted.',
    `To delete the report sooner, reply to this email (${a.mailFrom}) and ask us to delete it.`,
    '',
  ].join('\n');
  return { subject: 'Your WordPress audit report', text };
}

const DAY_MS = 86_400_000;
export const MAX_EMAIL_ATTEMPTS = 3;
export const EMAIL_GIVE_UP_MS = DAY_MS;

export interface MailDeps {
  store: Store;
  config: Config;
  mailer: Mailer;
  now?: () => Date;
}

/**
 * One delivery attempt for a stored request. Link tokens are never stored raw
 * (only their hash), so every attempt creates its own fresh link and the
 * message is built from it; an unsent link is simply never used.
 * Success blanks the address. A failure records the attempt and leaves the
 * request pending, unless it was the 3rd failure or 24 hours have passed, in
 * which case the request is marked failed (which also blanks the address).
 */
export async function attemptEmail(deps: MailDeps, row: EmailRow): Promise<'sent' | 'failed' | 'gave_up'> {
  const { store, config, mailer } = deps;
  const nowMs = (deps.now?.() ?? new Date()).getTime();
  const giveUp = () => {
    store.markEmailFailed(row.id);
    return 'gave_up' as const;
  };
  if (nowMs - new Date(row.createdAt).getTime() >= EMAIL_GIVE_UP_MS) return giveUp();
  const scan = store.getScan(row.scanId);
  if (scan?.status !== 'done' || !scan.finishedAt) return giveUp();
  const expiresAt = new Date(new Date(scan.finishedAt).getTime() + config.retentionDays * DAY_MS);
  if (expiresAt.getTime() <= nowMs) return giveUp();

  const token = randomToken();
  store.createReportLink({ tokenHash: hashToken(token), scanId: scan.id, expiresAt: expiresAt.toISOString() });
  const { subject, text } = buildReportEmail({ baseUrl: config.publicBaseUrl, token, mailFrom: config.mailFrom });
  let result: 'sent' | 'failed';
  try {
    result = await mailer.send({ to: row.email, subject, text });
  } catch {
    result = 'failed';
  }
  if (result === 'sent') {
    store.markEmailSent(row.id);
    return 'sent';
  }
  const attempts = store.recordEmailAttempt(row.id);
  if (attempts >= MAX_EMAIL_ATTEMPTS) return giveUp();
  return 'failed';
}

/** Called by the scheduler: retries every pending request once. */
export async function retryPendingEmails(deps: MailDeps): Promise<void> {
  for (const row of deps.store.pendingEmails()) {
    if (row.email === '') {
      deps.store.markEmailFailed(row.id);
      continue;
    }
    await attemptEmail(deps, row);
  }
}
