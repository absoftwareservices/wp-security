import { cleanText, evidenceLine, finalUrlOf } from '../shared.js';
import type { Check, TlsInfo } from '../types.js';

const DAY = 86_400_000;
/** The probe's fixed vocabulary; anything else (a custom probe, hostile text) prints as "not trusted". */
const REASONS = new Set(['self-signed', 'expired', 'not yet valid', 'name mismatch', 'untrusted issuer', 'revoked', 'not trusted']);

export const check: Check = {
  meta: {
    id: 'security.certificate',
    group: 'security',
    title: 'The site certificate is untrusted or about to expire',
    why: 'Visitors see a full-page browser warning when the certificate is not trusted or has expired, and most will leave. Search engines also notice.',
    fix: [
      'Ask your host to renew or reissue the SSL certificate (most hosts do it for free).',
      'Turn on automatic renewal so it does not lapse again.',
      'Open the site in a private window afterwards and check there is no warning.',
    ],
    effort: 'about 30 minutes',
    canFix: true,
  },
  async run(ctx) {
    const final = finalUrlOf(ctx);
    if (!final) return { findings: [], couldntTell: ['the final address of the homepage could not be read'] };
    if (final.protocol !== 'https:') return { findings: [] }; // nothing to probe: security.https-redirect reports the plain-http site
    const host = final.hostname;
    const label = cleanText(host);

    let info: TlsInfo;
    try {
      info = await ctx.memo(`tls:${host}`, () => ctx.tls(host));
    } catch {
      return { findings: [], couldntTell: [evidenceLine(`the certificate for ${label} could not be read`)] };
    }
    if (info.error) return { findings: [], couldntTell: [evidenceLine(`the certificate for ${label} could not be read (${cleanText(info.error, 60)})`)] };

    if (!info.authorized) {
      const why = REASONS.has(info.authorizationError ?? '') ? info.authorizationError : 'not trusted';
      return { findings: [{ severity: 'critical', evidence: [evidenceLine(`the certificate for ${label} is not trusted by browsers (${why})`)] }] };
    }
    const to = info.validTo;
    if (!(to instanceof Date) || Number.isNaN(to.getTime()) || Number.isNaN(ctx.now.getTime())) {
      return { findings: [], couldntTell: [evidenceLine(`the certificate for ${label} has no readable expiry date`)] };
    }
    const ms = to.getTime() - ctx.now.getTime();
    const left = Math.floor(ms / DAY);
    const when = to.toISOString().slice(0, 10);
    const text = ms < 0 ? `the certificate for ${label} expired on ${when}` : `the certificate for ${label} expires on ${when} (${left} days left)`;
    if (ms < 14 * DAY) return { findings: [{ severity: 'critical', evidence: [evidenceLine(text)] }] };
    if (ms < 30 * DAY) return { findings: [{ severity: 'warning', evidence: [evidenceLine(text)] }] };
    return { findings: [] };
  },
};
