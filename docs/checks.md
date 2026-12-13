# Checks

<!-- Generated from the check registry by `pnpm --filter @absoftware/wp-audit-core run docs`. Do not edit by hand. -->

wp-audit runs 36 checks. Each one is a small module with an id, a plain-language reason it matters, fix steps and a rough effort.
The severity of a finding (critical, warning or info) depends on what the check sees, so it is shown in the report, not here.
A check that cannot tell reports "couldn't tell", which is never a pass.

## Security (14)

| Id | Title | Why it matters | Effort |
|---|---|---|---|
| `security.core-outdated` | WordPress is not on the latest release | Each WordPress release fixes problems found since the last one. Sites that fall behind keep the known ones. | about 30 minutes |
| `security.plugin-outdated` | Some plugins are not on their latest version | Plugin updates often fix security problems and bugs. An out-of-date plugin keeps whatever was fixed later. | about 30 minutes |
| `security.plugin-closed` | A plugin has been closed on wordpress.org | The plugin directory closes a plugin when it has a serious problem or is no longer maintained. A closed plugin gets no more fixes. | about 2 hours |
| `security.plugin-abandoned` | A plugin has not been updated in over 2 years | A plugin that nobody has updated for years may no longer work with current WordPress and PHP. If a problem is found in it, nobody may fix it. | about 2 hours |
| `security.vulnerable-component` | A WordPress component has a known security hole | Wordfence has published a security problem that affects the version this site appears to run. Attackers read the same public lists. | about 1 hour |
| `security.user-enumeration` | Usernames can be listed by anyone | Visitors can see the login names of your users. That gives password-guessing bots half of what they need. | about 30 minutes |
| `security.xmlrpc` | The old XML-RPC entry point is switched on | xmlrpc.php is an older way for apps to talk to WordPress, and automated password guessing often targets it. Most sites no longer need it. | about 15 minutes |
| `security.exposed-files` | Private files are reachable from the internet | A leftover backup, settings file or log can hold passwords and other private details, and anyone who guesses the address can download it. The file contents were not read or kept. | about 1 hour |
| `security.php-version` | The site runs on a PHP version that no longer gets fixes | PHP versions past their end of life stop receiving security fixes, so any newly found problem stays open. The version is visible to anyone in the response headers. | about 30 minutes |
| `security.https-redirect` | Visitors are not always sent to the https version of the site | Pages served over plain http can be read or changed by anyone on the network between the visitor and the site. Browsers also label such pages "Not secure". | about 1 hour |
| `security.certificate` | The site certificate is untrusted or about to expire | Visitors see a full-page browser warning when the certificate is not trusted or has expired, and most will leave. Search engines also notice. | about 30 minutes |
| `security.hsts` | Browsers are not told to always use https | Without a Strict-Transport-Security header, a visitor who types the plain http address can be intercepted before the redirect to https happens. | about 15 minutes |
| `security.mixed-content` | Some page content still loads over plain http | An https page that pulls in scripts, styles or images over http lets anyone on the network alter them. Browsers may block those parts or show a warning. | about 1 hour |
| `security.headers` | Some browser protection headers are not set | These response headers tell browsers to limit what a page can do, which blunts some common attacks such as clickjacking. Missing ones are a hardening gap, not a fault. | about 45 minutes |

## Speed (11)

| Id | Title | Why it matters | Effort |
|---|---|---|---|
| `speed.performance-score` | Mobile speed score is low | Google's Lighthouse gives the page a 0-100 speed score for a simulated phone; a low score points to a page that loads slowly for some visitors. | about 2 hours |
| `speed.lcp` | The main content is slow to appear | Largest Contentful Paint is how long the biggest visible element (often a hero image or heading) takes to show; long waits feel slow to visitors. | about 2 hours |
| `speed.cls` | The page layout jumps while loading | Cumulative Layout Shift measures how much content moves around as the page loads, which makes visitors tap the wrong thing or lose their place. | about 1 hour |
| `speed.responsiveness` | The page is slow to respond to taps and clicks | When scripts keep the browser busy, taps, clicks and typing take longer to have any effect, which feels sluggish. | about 2 hours |
| `speed.ttfb` | The server is slow to start answering | The time before the server begins sending the page delays everything else, so a slow start slows every visit. | about 1 hour |
| `speed.page-weight` | The page is very large to download | A heavy page takes longer to load and uses more of a visitor's mobile data, especially on a slow connection. | about 1 hour |
| `speed.images` | Images could be much smaller | Large or unoptimised images are often the biggest part of a page, and they make it slower to load, especially on a phone. | about 1 hour |
| `speed.render-blocking` | Scripts and styles delay the first paint | Files the browser must load before it can show anything hold the page back, so visitors wait longer for the first view. | about 1 hour |
| `speed.compression` | Text files are sent without compression | Pages, scripts and styles can be sent compressed, which makes them much smaller to download; this site sends some of them uncompressed. | about 30 minutes |
| `speed.caching-headers` | Files are not kept in visitors' browsers for long | When images, scripts and styles are not cached for long, returning visitors download them again on every visit. | about 30 minutes |
| `speed.plugin-bloat` | Plugins load many script and style files on the homepage | Each plugin file is another request the browser must make, so many of them add up to a slower page. | about 1 hour |

## Search visibility (7)

| Id | Title | Why it matters | Effort |
|---|---|---|---|
| `search.noindex` | The site asks search engines not to list it | A noindex setting or a robots.txt that blocks everything keeps the site out of search results. It is often left on by accident after a site is built. | about 15 minutes |
| `search.robots` | The site has no robots.txt file | A robots.txt file tells search engines which parts of the site to skip and where the sitemap is. Without one, crawlers use their own defaults. | about 30 minutes |
| `search.sitemap` | No working sitemap was found | A sitemap lists the pages you want search engines to find, which helps new and deep pages get discovered. A sitemap address that does not answer gives crawlers nothing to read. | about 30 minutes |
| `search.title-meta` | The home page title or description needs attention | The page title and description are what search results usually show for your site. A missing title, or the default "Just another WordPress site" line, makes the listing look unfinished. | about 15 minutes |
| `search.h1-canonical` | The home page heading or canonical link needs attention | One main heading (h1) tells visitors and search engines what the page is about. A canonical link says which address is the official one when the same page can be reached in several ways. | about 30 minutes |
| `search.redirect-consistency` | The site answers on both www and non-www addresses | When both example.com and www.example.com show the site without one redirecting to the other, search engines may see two copies of every page. Choosing one and redirecting the other keeps the listing in one place. | about 30 minutes |
| `search.not-found-status` | Pages that do not exist answer as if they do | When a made-up address returns "200 OK" instead of "404 Not Found", search engines can treat error pages as real pages. That wastes their attention on pages that are not there. | about 1 hour |

## Upkeep (4)

| Id | Title | Why it matters | Effort |
|---|---|---|---|
| `upkeep.copyright-year` | The footer copyright year looks out of date | A footer that still shows an old year can make visitors wonder whether the site is looked after. It is a small sign, and an easy one to fix. | about 15 minutes |
| `upkeep.recent-posts` | The newest post is over 12 months old | A blog with nothing new for a year can look abandoned to visitors, and search engines have little fresh to show. This only matters if the site is meant to publish regularly. | about 1 hour |
| `upkeep.theme-abandoned` | The theme is closed or no longer updated | A theme that wordpress.org has closed, or that has not been updated in years, may stop working with current WordPress and may not get fixes if a problem is found. | about 4 hours |
| `upkeep.many-plugins` | The site uses a lot of plugins | Every plugin is more code to keep updated and more that can slow the site or clash with another plugin. A long list is worth a tidy-up. | about 2 hours |
