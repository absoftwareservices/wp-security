import { writeFileSync } from 'node:fs';
import { z } from 'zod';
import { ReportSchema } from '../src/types.js';

const target = new URL('../report.schema.json', import.meta.url);
writeFileSync(target, JSON.stringify(z.toJSONSchema(ReportSchema), null, 2) + '\n');
