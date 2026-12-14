import { createHash, createHmac, randomBytes } from 'node:crypto';

/** URL-safe base64 (no padding) from crypto.randomBytes. */
export function randomId(bytes = 16): string {
  return randomBytes(bytes).toString('base64url');
}

/** 32 random bytes: 256 bits, 43 URL-safe characters. */
export function randomToken(): string {
  return randomId(32);
}

/** SHA-256 hex of a high-entropy token. Only this hash is stored. */
export function hashToken(token: string): string {
  return createHash('sha256').update(token).digest('hex');
}

/** HMAC-SHA-256 hex, for values with low entropy (IPs, emails, domains). */
export function keyedHash(secret: string, value: string): string {
  return createHmac('sha256', secret).update(value).digest('hex');
}

/**
 * The one keyed hash of an email address, used by the report-email route, the lead route and
 * the delete-on-request script, so the key shape cannot drift between them.
 */
export function emailHash(secret: string, address: string): string {
  return keyedHash(secret, `email:${address.trim().toLowerCase()}`);
}
