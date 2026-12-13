import type { FetchResult } from '../../src/net/safe-fetcher.js';

export interface WpFixtureOptions {
  title?: string;
  generator?: string | null;
  coreVersion?: string;
  plugins?: { slug: string; ver?: string; stableTag?: string; cdnHost?: string }[];
  theme?: { slug: string; ver?: string };
  footer?: string;
  robotsMeta?: string;
  metaDescription?: boolean;
  h1Count?: number;
  canonical?: boolean;
  httpSubresource?: boolean;
  headers?: Record<string, string>;
  latestPostDate?: string;
}

const HTML = 'text/html; charset=UTF-8';

/**
 * Absolute-URL routes for stubFetcher describing a CLEAN site: no check in the catalogue fires with the defaults.
 * Tests override one thing at a time. A plugin gets a readme.txt route only when `stableTag` is given.
 */
export function wpSiteRoutes(origin: string, options: WpFixtureOptions = {}): Record<string, Partial<FetchResult>> {
  const o = origin.replace(/\/+$/, '');
  const now = new Date();
  const lastMonth = new Date(Date.UTC(now.getUTCFullYear(), now.getUTCMonth() - 1, 15));
  const coreVersion = options.coreVersion ?? '6.8';
  const generator = options.generator === undefined ? `WordPress ${coreVersion}` : options.generator;
  const plugins = options.plugins ?? [
    { slug: 'akismet', ver: '5.3' },
    { slug: 'contact-form-7', ver: '6.0' },
  ];
  const theme = options.theme ?? { slug: 'twentytwentyfive', ver: '1.0' };
  const title = options.title ?? 'Clean Site';
  const postDate = options.latestPostDate ?? lastMonth.toISOString();
  const q = (v?: string): string => (v ? `?ver=${v}` : '');

  const head: string[] = [];
  if (title !== '') head.push(`<title>${title}</title>`);
  if (options.metaDescription !== false) head.push('<meta name="description" content="A clean test site.">');
  if (options.robotsMeta) head.push(`<meta name="robots" content="${options.robotsMeta}">`);
  if (options.canonical !== false) head.push(`<link rel="canonical" href="${o}/">`);
  if (generator !== null) head.push(`<meta name="generator" content="${generator}">`);
  head.push(`<link rel="https://api.w.org/" href="${o}/wp-json/">`);
  head.push(`<link rel="stylesheet" href="${o}/wp-content/themes/${theme.slug}/style.css${q(theme.ver)}">`);
  for (const p of plugins) {
    const host = p.cdnHost ? `https://${p.cdnHost}` : o;
    head.push(`<link rel="stylesheet" href="${host}/wp-content/plugins/${p.slug}/assets/style.css${q(p.ver)}">`);
    head.push(`<script src="${host}/wp-content/plugins/${p.slug}/assets/app.js${q(p.ver)}"></script>`);
  }
  const body: string[] = [];
  for (let i = 0; i < (options.h1Count ?? 1); i++) body.push(`<h1>Welcome ${i + 1}</h1>`);
  body.push(`<article><time datetime="${postDate}">${postDate.slice(0, 10)}</time></article>`);
  if (options.httpSubresource) body.push('<img src="http://cdn.example.net/logo.png">');
  body.push(`<footer>${options.footer ?? `&copy; ${now.getUTCFullYear()} ${title}`}</footer>`);
  const homepage = `<!DOCTYPE html><html><head>${head.join('')}</head><body>${body.join('')}</body></html>`;

  const secure = o.startsWith('https:');
  const headers: Record<string, string> = {
    'content-type': HTML,
    'content-security-policy': "default-src 'self'",
    'x-frame-options': 'SAMEORIGIN',
    'x-content-type-options': 'nosniff',
    'referrer-policy': 'strict-origin-when-cross-origin',
    'permissions-policy': 'geolocation=()',
    ...(secure ? { 'strict-transport-security': 'max-age=31536000' } : {}),
    ...options.headers,
  };

  const home: Partial<FetchResult> = { status: 200, headers, body: homepage };
  const url = new URL(o);
  const altHost = url.hostname.startsWith('www.') ? url.hostname.slice(4) : `www.${url.hostname}`;
  const redirected = (from: string): Partial<FetchResult> => ({ ...home, finalUrl: `${o}/`, redirects: [`${o}/`], url: from });
  const routes: Record<string, Partial<FetchResult>> = {
    [`${o}/`]: home,
    [`${url.protocol}//${altHost}/`]: redirected(`${url.protocol}//${altHost}/`),
    [`http://${url.hostname}/`]: secure ? redirected(`http://${url.hostname}/`) : home,
    [`${o}/feed/`]: {
      status: 200,
      headers: { 'content-type': 'application/rss+xml' },
      body: `<?xml version="1.0"?><rss version="2.0"><channel><item><pubDate>${new Date(postDate).toUTCString()}</pubDate></item></channel></rss>`,
    },
    [`${o}/readme.html`]: {
      status: 200,
      headers: { 'content-type': HTML },
      body: `<!DOCTYPE html><html><body><h1 id="logo"><a href="https://wordpress.org/"><img alt="WordPress" src="wp-admin/images/wordpress-logo.png" /></a>\n<br /> Version ${coreVersion}\n</h1></body></html>`,
    },
    [`${o}/wp-links-opml.php`]: { status: 200, headers: { 'content-type': 'text/xml' }, body: `<opml version="1.0"><head><title>Links</title></head></opml>` },
    [`${o}/wp-content/themes/${theme.slug}/style.css`]: {
      status: 200,
      headers: { 'content-type': 'text/css' },
      body: `/*\nTheme Name: ${theme.slug}\nVersion: ${theme.ver ?? '1.0'}\n*/`,
    },
    [`${o}/robots.txt`]: {
      status: 200,
      headers: { 'content-type': 'text/plain' },
      body: `User-agent: *\nDisallow: /wp-admin/\nSitemap: ${o}/wp-sitemap.xml\n`,
    },
    [`${o}/wp-sitemap.xml`]: { status: 200, headers: { 'content-type': 'application/xml' }, body: '<urlset></urlset>' },
    [`${o}/wp-json/wp/v2/users`]: { status: 200, headers: { 'content-type': 'application/json' }, body: '[]' },
    [`${o}/xmlrpc.php`]: { status: 404 },
  };
  for (const p of plugins) {
    if (p.stableTag) {
      routes[`${o}/wp-content/plugins/${p.slug}/readme.txt`] = {
        status: 200,
        headers: { 'content-type': 'text/plain' },
        body: `=== ${p.slug} ===\nStable tag: ${p.stableTag}\n`,
      };
    }
  }
  return routes;
}
