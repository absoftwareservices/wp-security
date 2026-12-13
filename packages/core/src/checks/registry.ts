import type { Check } from './types.js';
import { check as coreOutdated } from './security/core-outdated.js';
import { check as pluginOutdated } from './security/plugin-outdated.js';
import { check as pluginClosed } from './security/plugin-closed.js';
import { check as pluginAbandoned } from './security/plugin-abandoned.js';
import { check as vulnerableComponent } from './security/vulnerable-component.js';

import { check as userEnumeration } from './security/user-enumeration.js';
import { check as xmlrpc } from './security/xmlrpc.js';
import { check as exposedFiles } from './security/exposed-files.js';

/** Every check module exports exactly one `check`; later tasks add theirs here. */
export const allChecks: Check[] = [coreOutdated, pluginOutdated, pluginClosed, pluginAbandoned, vulnerableComponent, userEnumeration, xmlrpc, exposedFiles];
