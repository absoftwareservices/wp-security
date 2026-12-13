import { createTlsProbe } from '../../src/net/tls-probe.js';
import { createFetcher } from '../../src/net/safe-fetcher.js';

// Opt-in: WP_AUDIT_LIVE=1. Connects to the real badssl.com test hosts and example.com on port 443.
describe.skipIf(!process.env.WP_AUDIT_LIVE)('TLS probe (live)', () => {
  const probe = createTlsProbe();
  it('expired.badssl.com is not authorized', async () => {
    expect((await probe('expired.badssl.com')).authorized).toBe(false);
  });
  it('self-signed.badssl.com is not authorized', async () => {
    expect((await probe('self-signed.badssl.com')).authorized).toBe(false);
  });
  it('example.com is authorized with a future validTo', async () => {
    const info = await probe('example.com');
    expect(info.authorized).toBe(true);
    expect(info.validTo!.getTime()).toBeGreaterThan(Date.now());
  });
  it('the fetcher returns a page for expired.badssl.com instead of throwing', async () => {
    const r = await createFetcher().fetch('https://expired.badssl.com/');
    expect(r.status).toBeGreaterThan(0);
  });
});
