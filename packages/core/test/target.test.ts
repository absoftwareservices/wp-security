import { normalizeTarget, siteUrl, TargetError, type TargetErrorCode } from '../src/target.js';

function codeOf(input: string): TargetErrorCode | undefined {
  try {
    normalizeTarget(input);
  } catch (e) {
    expect(e).toBeInstanceOf(TargetError);
    return (e as TargetError).code;
  }
  return undefined;
}

describe('normalizeTarget accepts', () => {
  it.each([
    ['example.com', 'https://example.com/'],
    ['HTTP://Example.COM/Blog?x=1#top', 'http://example.com/Blog/'],
    ['  example.com/blog/  ', 'https://example.com/blog/'],
    ['http://8.8.8.8/', 'http://8.8.8.8/'],
    ['https://[2606:4700:4700::1111]/', 'https://[2606:4700:4700::1111]/'],
    ['https://example.com:443/', 'https://example.com/'],
    ['http://example.com:80', 'http://example.com/'],
    ['https://example.com./', 'https://example.com/'],
    ['https://example.com\\@127.0.0.1/', 'https://example.com/@127.0.0.1/'],
  ])('%s -> %s', (input, href) => {
    expect(normalizeTarget(input).url.href).toBe(href);
  });

  it('punycodes IDN hosts', () => {
    const t = normalizeTarget('https://bücher.example');
    expect(t.host).toBe('xn--bcher-kva.example');
    expect(t.url.hostname).toBe('xn--bcher-kva.example');
  });
  it('exposes host for ip literals', () => {
    expect(normalizeTarget('http://8.8.8.8/').host).toBe('8.8.8.8');
  });
});

describe('normalizeTarget rejects', () => {
  it.each([
    ['example.com:8443', 'unsupported-port'],
    ['https://example.com:8443/', 'unsupported-port'],
    ['http://example.com:8080', 'unsupported-port'],
    ['http://example.com:0', 'unsupported-port'],
    ['ftp://example.com', 'unsupported-scheme'],
    ['file:///etc/passwd', 'unsupported-scheme'],
    ['gopher://example.com', 'unsupported-scheme'],
    ['https://user:pw@example.com', 'credentials-not-allowed'],
    ['https://user@example.com', 'credentials-not-allowed'],
    ['', 'empty'],
    ['   ', 'empty'],
    ['not a url', 'invalid-url'],
    ['https://exa mple.com', 'invalid-url'],
    ['https://example.com/\nfoo', 'invalid-url'],
    ['https://', 'invalid-url'],
    ['http://localhost', 'forbidden-host'],
    ['http://localhost./', 'forbidden-host'],
    ['http://LOCALHOST:80', 'forbidden-host'],
    ['https://intranet', 'forbidden-host'],
    ['http://127.0.0.1', 'forbidden-host'],
    ['http://2130706433/', 'forbidden-host'],
    ['http://0x7f.1/', 'forbidden-host'],
    ['http://0177.0.0.1/', 'forbidden-host'],
    ['http://127.1/', 'forbidden-host'],
    ['http://[::1]/', 'forbidden-host'],
    ['http://[::ffff:127.0.0.1]/', 'forbidden-host'],
    ['http://[::ffff:7f00:1]/', 'forbidden-host'],
    ['http://[fd00:ec2::254]/', 'forbidden-host'],
    ['http://169.254.169.254/latest/meta-data', 'forbidden-host'],
    ['http://169.254.169.254./', 'forbidden-host'],
    ['https://x.local', 'forbidden-host'],
    ['https://svc.internal', 'forbidden-host'],
    ['https://a.localhost', 'forbidden-host'],
    ['10.0.0.1', 'forbidden-host'],
  ])('%j -> %s', (input, code) => {
    expect(codeOf(input)).toBe(code);
  });
});

describe('siteUrl', () => {
  const t = normalizeTarget('https://x.com/blog/');
  it('resolves relative to the audited URL', () => {
    expect(siteUrl(t, 'wp-json/wp/v2/users').href).toBe('https://x.com/blog/wp-json/wp/v2/users');
    expect(siteUrl(t, '?author=1').href).toBe('https://x.com/blog/?author=1');
    expect(siteUrl(t, '').href).toBe('https://x.com/blog/');
  });
  it('treats a leading slash as relative to the install, not the host root', () => {
    expect(siteUrl(t, '/robots.txt').href).toBe('https://x.com/blog/robots.txt');
  });
  it('cannot be steered to another host', () => {
    expect(() => siteUrl(t, 'https://evil.example/')).toThrow();
    // leading slashes are stripped, so these stay on the audited host as plain paths
    expect(siteUrl(t, '//evil.example/x').href).toBe('https://x.com/blog/evil.example/x');
    expect(siteUrl(t, '\\\\evil.example/x').origin).toBe('https://x.com');
  });
  it('works for a root install', () => {
    expect(siteUrl(normalizeTarget('example.com'), 'xmlrpc.php').href).toBe('https://example.com/xmlrpc.php');
  });
});

describe('normalizeTarget unsafeTestAllowlist (tests only)', () => {
  it('refuses a loopback address with a test port by default', () => {
    expect(() => normalizeTarget('http://127.0.0.1:41234/')).toThrow(TargetError);
  });
  it('accepts exactly the listed host:port and nothing else', () => {
    const allow = ['127.0.0.1:41234'];
    expect(normalizeTarget('http://127.0.0.1:41234/', { unsafeTestAllowlist: allow }).url.href).toBe('http://127.0.0.1:41234/');
    expect(() => normalizeTarget('http://127.0.0.1:41235/', { unsafeTestAllowlist: allow })).toThrow(TargetError);
    expect(() => normalizeTarget('http://localhost:41234/', { unsafeTestAllowlist: allow })).toThrow(TargetError);
  });
  it('still refuses credentials in an allowlisted address', () => {
    expect(() => normalizeTarget('http://u:p@127.0.0.1:41234/', { unsafeTestAllowlist: ['127.0.0.1:41234'] })).toThrow(TargetError);
  });
});
