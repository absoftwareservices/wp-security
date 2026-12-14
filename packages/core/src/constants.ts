import { createRequire } from 'node:module';

const require = createRequire(import.meta.url);
const pkg = require('../package.json') as { version: string };

// Placeholders: replace before publishing.
export const TOOL_NAME = 'wp-audit';
export const TOOL_VERSION: string = pkg.version;
export const EXPLAINER_URL = 'https://absoftwareservices.com/wordpress-check';
export const CTA_URL = 'https://example.com/wp-audit';
export const SCORE_DOC_URL = 'https://github.com/absoftwareservices/wp-security#how-the-score-works';
export const USER_AGENT = `${TOOL_NAME}/${TOOL_VERSION} (+${EXPLAINER_URL})`;
