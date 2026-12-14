/** Bot check behind an interface: another provider is a one-file swap. */
export interface BotCheck {
  verify(token: string | undefined, ip: string): Promise<boolean>;
}

const SITEVERIFY_URL = 'https://challenges.cloudflare.com/turnstile/v0/siteverify';
const TIMEOUT_MS = 5000;

/**
 * Cloudflare Turnstile. The secret goes only into the request body. Any failure
 * (network, timeout, non-2xx, bad JSON, success !== true) is `false`. Never throws, never logs.
 */
export function createTurnstileBotCheck(secret: string, http: typeof fetch = fetch): BotCheck {
  return {
    async verify(token, ip) {
      if (typeof token !== 'string' || token === '') return false;
      try {
        const res = await http(SITEVERIFY_URL, {
          method: 'POST',
          headers: { 'content-type': 'application/x-www-form-urlencoded' },
          body: new URLSearchParams({ secret, response: token, remoteip: ip }).toString(),
          signal: AbortSignal.timeout(TIMEOUT_MS),
          redirect: 'error',
        });
        if (!res.ok) return false;
        const data = (await res.json()) as { success?: unknown };
        return data?.success === true;
      } catch {
        return false;
      }
    },
  };
}

/** For tests. */
export function createFakeBotCheck(result: boolean): BotCheck {
  return { verify: async () => result };
}
