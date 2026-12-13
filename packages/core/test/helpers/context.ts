import { stubFetcher } from './stub-fetcher.js';
import { wpSiteRoutes, type WpFixtureOptions } from './wp-fixture.js';
import type { FetchError, FetchResult } from '../../src/net/safe-fetcher.js';
import type { CheckContext, TlsProbe } from '../../src/checks/types.js';
import type { DirectoryEntry, WpOrgClient } from '../../src/data/wporg.js';
import { normalizeTarget } from '../../src/target.js';
import { buildSnapshot } from '../../src/snapshot.js';
import { createMemo } from '../../src/memo.js';
import { detectCoreVersion } from '../../src/detect/core-version.js';
import { findExtensions, resolveExtensionVersions } from '../../src/detect/extensions.js';

export interface ContextOverrides {
  site?: WpFixtureOptions;
  routes?: Record<string, Partial<FetchResult> | FetchError>;
  budget?: number;
  data?: Partial<CheckContext['data']>;
  tls?: TlsProbe;
  now?: Date;
}

export const FIXTURE_NOW = new Date('2026-12-12T00:00:00Z');

/** A clean fixture site at https://example.test/ with detection run through the real code. */
export async function makeContext(overrides: ContextOverrides = {}): Promise<CheckContext> {
  const origin = 'https://example.test';
  const now = overrides.now ?? FIXTURE_NOW;
  const routes = { ...wpSiteRoutes(origin, overrides.site), ...overrides.routes };
  const fetcher = stubFetcher(routes, overrides.budget === undefined ? {} : { budget: overrides.budget });
  const target = normalizeTarget(`${origin}/`);
  const memo = createMemo();
  const snapshot = await buildSnapshot(fetcher, target);
  const core = await detectCoreVersion({ snapshot, fetcher, target, memo });
  const found = findExtensions(snapshot, core.version);
  const resolved = await resolveExtensionVersions(found, fetcher, target);
  const plugins = resolved.filter((e) => e.type === 'plugin');
  const themes = resolved.filter((e) => e.type === 'theme');

  const installed = new Map<string, string | undefined>();
  for (const e of resolved) installed.set(`${e.type}:${e.slug}`, e.version);
  const lastUpdated = new Date(Date.UTC(now.getUTCFullYear(), now.getUTCMonth() - 1, 1));
  const open = (kind: 'plugin' | 'theme', slug: string): DirectoryEntry => {
    const key = slug.toLowerCase();
    return { status: 'open', slug: key, version: installed.get(`${kind}:${key}`) ?? '1.0', lastUpdated };
  };
  const wporg: WpOrgClient = {
    latestCoreVersion: async () => core.version ?? '6.8',
    plugin: async (slug) => open('plugin', slug),
    theme: async (slug) => open('theme', slug),
  };

  return {
    target,
    snapshot,
    fetcher,
    memo,
    now,
    tls: overrides.tls ?? (async () => ({ authorized: true, validTo: new Date(now.getTime() + 90 * 86_400_000) })),
    detected: { core, plugins, themes },
    data: { wporg, ...overrides.data },
  };
}
