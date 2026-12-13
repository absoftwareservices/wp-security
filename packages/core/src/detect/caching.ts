/** Caching layers that response headers give away. Header values are only compared, never printed. */
export function detectCaching(headers: Record<string, string>): string[] {
  const h: Record<string, string> = {};
  for (const [k, v] of Object.entries(headers)) h[k.toLowerCase()] = typeof v === 'string' ? v.toLowerCase() : '';
  const has = (k: string): boolean => k in h;
  const found: string[] = [];
  if (has('cf-cache-status') || h['server']?.includes('cloudflare')) found.push('Cloudflare');
  if (has('x-litespeed-cache')) found.push('LiteSpeed cache');
  if (has('x-varnish') || h['via']?.includes('varnish')) found.push('Varnish');
  if (h['x-powered-by']?.includes('wp rocket') || has('x-wp-rocket') || has('x-rocket-cache')) found.push('WP Rocket');
  if (has('x-sucuri-cache')) found.push('Sucuri cache');
  if (has('x-nginx-cache') || has('x-fastcgi-cache') || has('x-proxy-cache')) found.push('nginx cache');
  return found;
}
