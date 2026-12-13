import { detectCaching } from '../src/detect/caching.js';

describe('detectCaching', () => {
  it.each([
    [{ 'cf-cache-status': 'HIT' }, ['Cloudflare']],
    [{ 'x-litespeed-cache': 'hit' }, ['LiteSpeed cache']],
    [{ 'x-varnish': '123 456' }, ['Varnish']],
    [{ 'x-powered-by': 'WP Rocket' }, ['WP Rocket']],
    [{ 'x-sucuri-cache': 'HIT' }, ['Sucuri cache']],
    [{ 'x-nginx-cache': 'HIT' }, ['nginx cache']],
    [{ 'CF-Cache-Status': 'MISS' }, ['Cloudflare']],
    [{}, []],
    [{ server: 'Apache', 'content-type': 'text/html' }, []],
  ])('%j -> %j', (headers, expected) => {
    expect(detectCaching(headers as Record<string, string>)).toEqual(expected);
  });

  it('lists each layer once', () => {
    expect(detectCaching({ 'cf-cache-status': 'HIT', server: 'cloudflare', 'x-varnish': '1' }).sort()).toEqual(['Cloudflare', 'Varnish']);
  });
});
