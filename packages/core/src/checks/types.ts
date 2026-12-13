import type { CheckGroup, Reference, Severity } from '../types.js';
import type { Target } from '../target.js';
import type { SiteSnapshot } from '../snapshot.js';
import type { SafeFetcher } from '../net/safe-fetcher.js';
import type { Memo } from '../memo.js';
import type { DetectedVersion } from '../detect/core-version.js';
import type { DetectedExtension } from '../detect/extensions.js';
import type { WpOrgClient } from '../data/wporg.js';
import type { VulnIndex } from '../data/vuln-index.js';
import type { PageSpeedClient } from '../data/pagespeed.js';

export interface CheckMeta {
  id: string;
  group: CheckGroup;
  title: string;
  why: string;
  fix: string[];
  effort: string;
  canFix: boolean;
}

/** Finding id = `${meta.id}:${subject}` when subject is set; `title` overrides meta.title. */
export interface FindingDraft {
  severity: Severity;
  evidence: string[];
  subject?: string;
  title?: string;
  references?: Reference[];
}

export interface CheckOutcome {
  findings: FindingDraft[];
  couldntTell?: string[];
}

export interface TlsInfo {
  authorized: boolean;
  authorizationError?: string;
  validTo?: Date;
  error?: string;
}
export type TlsProbe = (hostname: string) => Promise<TlsInfo>;

export interface CheckContext {
  target: Target;
  snapshot: SiteSnapshot;
  fetcher: SafeFetcher;
  memo: Memo;
  now: Date;
  tls: TlsProbe;
  detected: { core: DetectedVersion; plugins: DetectedExtension[]; themes: DetectedExtension[] };
  data: { wporg: WpOrgClient; vulnIndex?: VulnIndex; pageSpeed?: PageSpeedClient };
}

export interface Check {
  meta: CheckMeta;
  run(ctx: CheckContext): Promise<CheckOutcome>;
}
