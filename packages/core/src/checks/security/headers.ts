import { evidenceLine, snapshotBlockNote, snapshotHeader } from '../shared.js';
import type { Check, CheckContext } from '../types.js';

const present = (ctx: CheckContext, name: string): boolean => (snapshotHeader(ctx, name) ?? '').trim() !== '';

export const check: Check = {
  meta: {
    id: 'security.headers',
    group: 'security',
    title: 'Some browser protection headers are not set',
    why: 'These response headers tell browsers to limit what a page can do, which blunts some common attacks such as clickjacking. Missing ones are a hardening gap, not a fault.',
    fix: [
      'Add the missing headers at the host, in the server configuration, or with a security plugin that sets headers.',
      'Start with X-Content-Type-Options: nosniff and Referrer-Policy, which rarely break anything; add Content-Security-Policy last and test it.',
    ],
    effort: 'about 45 minutes',
    canFix: true,
  },
  async run(ctx) {
    const blockNote = snapshotBlockNote(ctx);
    if (blockNote) return { findings: [], couldntTell: [blockNote] };
    const missing: string[] = [];
    if (!present(ctx, 'content-security-policy')) missing.push('Content-Security-Policy');
    const framing = present(ctx, 'x-frame-options') || /(^|[;\s])frame-ancestors\s/i.test(snapshotHeader(ctx, 'content-security-policy') ?? '');
    if (!framing) missing.push('X-Frame-Options (or frame-ancestors)');
    if (!present(ctx, 'x-content-type-options')) missing.push('X-Content-Type-Options');
    if (!present(ctx, 'referrer-policy')) missing.push('Referrer-Policy');
    if (!present(ctx, 'permissions-policy')) missing.push('Permissions-Policy');
    if (missing.length === 0) return { findings: [] };
    return { findings: [{ severity: 'info', evidence: [evidenceLine(`the homepage response does not set: ${missing.join(', ')}`)] }] };
  },
};
