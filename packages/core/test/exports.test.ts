import * as core from '../src/index.js';

// Pins the public runtime export list: an accidental removal (or an unreviewed addition) fails here.
const EXPECTED = [
  'CheckGroupSchema', 'CouldntTellSchema', 'CTA_URL', 'DetectedItemSchema', 'EXPLAINER_URL', 'FEED_TIMEOUT_MS', 'FEED_URL',
  'FeedError', 'FeedRateLimitedError', 'FetchError', 'FindingSchema', 'GROUPS', 'LEFTOVER_PROBES', 'MAX_FEED_BYTES',
  'OUTSIDE_LIMITS', 'PageSpeedError', 'ReferenceSchema', 'ReportSchema', 'SCORE_DOC_URL', 'SEVERITIES', 'SeveritySchema',
  'TOOL_NAME', 'TOOL_VERSION', 'TargetError', 'USER_AGENT', 'WEIGHTS', 'allChecks', 'buildIndex', 'compareVersions',
  'compareVersionsSafe', 'computeScore', 'createFetcher', 'createPageSpeedClient', 'createTlsProbe', 'createWpOrgClient',
  'escapeHtml', 'fetchWordfenceFeed', 'matchVulnerabilities', 'matchVulnerabilitiesDetailed', 'normalizeTarget',
  'noticesFor', 'parseIndex', 'renderHtml', 'renderMarkdown', 'renderText', 'runAudit', 'sanitizeText',
];

describe('public exports', () => {
  it('match the pinned list', () => {
    expect(Object.keys(core).sort()).toEqual([...EXPECTED].sort());
  });
});
