export type LogValue = string | number | boolean | LogValue[] | { [k: string]: LogValue };
export type LogFields = Record<string, LogValue>;

export interface Logger {
  info(event: string, fields?: LogFields): void;
  warn(event: string, fields?: LogFields): void;
  error(event: string, fields?: LogFields): void;
}

// Matched against the KEY name only, case-insensitively, at any depth.
const SENSITIVE = /key|secret|token|auth|pass|session|cookie|email/i;
const MAX_STRING = 200;
const MAX_DEPTH = 5;

function clean(v: LogValue, depth: number): LogValue {
  if (typeof v === 'string') return v.length > MAX_STRING ? v.length : v;
  if (typeof v !== 'object' || v === null) return v;
  if (depth >= MAX_DEPTH) return '[too deep]';
  if (Array.isArray(v)) return v.map((x) => clean(x, depth + 1));
  const out: { [k: string]: LogValue } = {};
  for (const [k, x] of Object.entries(v)) out[k] = SENSITIVE.test(k) ? '[redacted]' : clean(x, depth + 1);
  return out;
}

export function createLogger(opts: { sink?: (line: string) => void } = {}): Logger {
  const sink = opts.sink ?? ((line: string) => process.stdout.write(`${line}\n`));
  function write(level: string, event: string, fields: LogFields = {}): void {
    const out: Record<string, LogValue> = {};
    for (const [k, v] of Object.entries(fields)) out[k] = SENSITIVE.test(k) ? '[redacted]' : clean(v, 1);
    out.level = level;
    out.event = event;
    out.time = new Date().toISOString();
    sink(JSON.stringify(out));
  }
  return {
    info: (e, f) => write('info', e, f),
    warn: (e, f) => write('warn', e, f),
    error: (e, f) => write('error', e, f),
  };
}
