import * as tls from 'node:tls';
import { isIP } from 'node:net';
import { createGuardedLookup, isForbiddenAddress, isForbiddenHostName, type LookupFn } from './address-guard.js';
import type { TlsInfo, TlsProbe } from '../checks/types.js';

export interface TlsProbeOptions {
  /** Guarded DNS lookup; defaults to `createGuardedLookup()`. Tests inject a stub resolver through it. */
  lookup?: LookupFn;
  /** Whole-probe timeout in ms (default 6000), counted from the start: it covers the DNS lookup as well as the handshake. */
  timeoutMs?: number;
  /** Replaces `tls.connect`. Tests only: lets a loopback server stand in for the checked address. */
  connect?: typeof tls.connect;
}

/** Fixed vocabulary for why a certificate is not trusted: raw TLS error text never leaves this module. */
function mapAuthorizationError(raw: unknown): string {
  const code = typeof raw === 'string' ? raw : raw instanceof Error ? raw.message : '';
  if (/SELF_SIGNED|SELF-SIGNED/i.test(code)) return 'self-signed';
  if (/EXPIRED/i.test(code)) return 'expired';
  if (/NOT_YET_VALID/i.test(code)) return 'not yet valid';
  if (/HOSTNAME|ALTNAME|ERR_TLS_CERT/i.test(code)) return 'name mismatch';
  if (/UNABLE_TO_GET|UNABLE_TO_VERIFY|ISSUER|CHAIN|LOCAL_ISSUER/i.test(code)) return 'untrusted issuer';
  if (/REVOKED/i.test(code)) return 'revoked';
  return 'not trusted';
}

const fail = (error: string): TlsInfo => ({ authorized: false, error });

function resolveChecked(lookup: LookupFn, host: string): Promise<string> {
  return new Promise((resolve, reject) => {
    (lookup as unknown as (h: string, o: object, cb: (e: Error | null, a?: unknown) => void) => void)(host, { all: true }, (err, addrs) => {
      if (err) return reject(err);
      const first = Array.isArray(addrs) ? (addrs[0] as { address?: unknown } | undefined)?.address : undefined;
      if (typeof first === 'string') resolve(first);
      else reject(new Error('no address'));
    });
  });
}

/**
 * Reads a host's certificate on port 443 only. The host is vetted first (IP literals never reach the lookup), resolved
 * through the guarded lookup (the returned address is vetted again before connecting), and the socket connects to the checked IP with SNI set to the host. One timeout, started before the lookup, bounds the whole probe. Certificate trust is
 * NOT enforced here (`rejectUnauthorized: false`, so an expired or self-signed certificate can still be read); validity
 * is recorded separately in `authorized` / `authorizationError`. No data is sent after the handshake and no credentials
 * exist in this path. Never throws: any failure is `{ authorized: false, error }`, which callers treat as "couldn't tell".
 */
export function createTlsProbe(opts: TlsProbeOptions = {}): TlsProbe {
  const lookup = opts.lookup ?? createGuardedLookup();
  const timeoutMs = opts.timeoutMs ?? 6000;
  const connect = opts.connect ?? tls.connect;

  return async function probe(hostname: string): Promise<TlsInfo> {
    const host = typeof hostname === 'string' ? hostname.trim().replace(/^\[|\]$/g, '') : '';
    if (host === '' || isForbiddenHostName(host)) return fail('address not allowed');

    return new Promise<TlsInfo>((resolve) => {
      let socket: tls.TLSSocket | undefined;
      let done = false;
      const finish = (info: TlsInfo): void => {
        if (done) return;
        done = true;
        clearTimeout(timer);
        socket?.destroy();
        resolve(info);
      };
      // Started before the DNS lookup, so it bounds the whole probe.
      const timer = setTimeout(() => finish(fail('timed out')), timeoutMs);
      timer.unref?.();

      void (async () => {
        let ip: string;
        try {
          ip = isIP(host) !== 0 ? host : await resolveChecked(lookup, host);
        } catch {
          return finish(fail('address could not be resolved or is not allowed'));
        }
        // Defence in depth: whatever lookup was injected, the address it returned is vetted again here.
        if (done) return;
        if (isForbiddenAddress(ip)) return finish(fail('address not allowed'));
        try {
          socket = connect(
            { host: ip, port: 443, servername: isIP(host) !== 0 ? undefined : host, rejectUnauthorized: false },
            () => {
              try {
                const cert = socket!.getPeerCertificate();
                const validTo = cert && typeof cert.valid_to === 'string' ? new Date(cert.valid_to) : undefined;
                const info: TlsInfo = { authorized: socket!.authorized === true };
                if (!info.authorized) info.authorizationError = mapAuthorizationError(socket!.authorizationError);
                if (validTo && !Number.isNaN(validTo.getTime())) info.validTo = validTo;
                finish(info);
              } catch {
                finish(fail('certificate could not be read'));
              }
            },
          );
          socket.on('error', () => finish(fail('TLS connection failed')));
          socket.on('close', () => finish(fail('connection closed before the certificate was read')));
        } catch {
          finish(fail('TLS connection failed'));
        }
      })();
    });
  };
}
