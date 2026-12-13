import { z } from 'zod';

export const SEVERITIES = ['critical', 'warning', 'info'] as const;
export const GROUPS = ['security', 'speed', 'search', 'upkeep'] as const;

export const SeveritySchema = z.enum(SEVERITIES);
export const CheckGroupSchema = z.enum(GROUPS);

export const ReferenceSchema = z.object({
  label: z.string(),
  url: z.string(),
  notices: z.array(z.string()),
});

export const FindingSchema = z.object({
  id: z.string(),
  group: CheckGroupSchema,
  severity: SeveritySchema,
  title: z.string(),
  evidence: z.array(z.string()),
  why: z.string(),
  fix: z.array(z.string()),
  effort: z.string(),
  canFix: z.boolean(),
  references: z.array(ReferenceSchema),
});

export const CouldntTellSchema = z.object({
  checkId: z.string(),
  group: z.union([CheckGroupSchema, z.literal('general')]),
  reason: z.string(),
});

export const DetectedItemSchema = z.object({
  type: z.enum(['core', 'plugin', 'theme']),
  slug: z.string(),
  version: z.string().optional(),
  versionSource: z.enum(['generator', 'feed', 'readme', 'opml', 'style', 'asset']).optional(),
  confidence: z.enum(['exact', 'inferred']).optional(),
});

export const ReportSchema = z.object({
  schemaVersion: z.literal(1),
  tool: z.object({ name: z.string(), version: z.string() }),
  target: z.object({ url: z.string(), finalUrl: z.string() }),
  scannedAt: z.string(), // ISO 8601
  wordpress: z.object({ detected: z.boolean(), signals: z.array(z.string()) }),
  score: z.object({
    value: z.number().nullable(), // null = not scored
    counts: z.object({ critical: z.number(), warning: z.number(), info: z.number() }),
  }),
  findings: z.array(FindingSchema),
  couldntTell: z.array(CouldntTellSchema),
  detected: z.array(DetectedItemSchema),
  caching: z.array(z.string()),
  notes: z.array(z.string()),
  dataFreshness: z.object({ vulnerabilityIndexUpdatedAt: z.string().optional() }),
  /** How many checks ran to completion. Optional: Reports written before this field existed stay valid. */
  coverage: z
    .object({
      checksRun: z.number(), // ran to completion (a check may still list its own couldn't-tell reasons)
      checksNotRun: z.number(), // selected but timed out, failed, or had no time or requests left
      checksSkipped: z.number(), // left out on purpose (a group switched off, e.g. --no-speed)
    })
    .optional(),
});

export type Severity = z.infer<typeof SeveritySchema>;
export type CheckGroup = z.infer<typeof CheckGroupSchema>;
export type Reference = z.infer<typeof ReferenceSchema>;
export type Finding = z.infer<typeof FindingSchema>;
export type CouldntTell = z.infer<typeof CouldntTellSchema>;
export type DetectedItem = z.infer<typeof DetectedItemSchema>;
export type Report = z.infer<typeof ReportSchema>;
