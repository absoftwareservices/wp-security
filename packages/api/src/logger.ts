export type LogFields = Record<string, string | number | boolean>;

export interface Logger {
  info(event: string, fields?: LogFields): void;
  warn(event: string, fields?: LogFields): void;
  error(event: string, fields?: LogFields): void;
}

const SENSITIVE = /key|secret|token|authorization|email|password|cookie/i;
const MAX_STRING = 200;

export function createLogger(opts: { sink?: (line: string) => void } = {}): Logger {
  const sink = opts.sink ?? ((line: string) => process.stdout.write(`${line}\n`));
  function write(level: string, event: string, fields: LogFields = {}): void {
    const out: Record<string, string | number | boolean> = {};
    for (const [k, v] of Object.entries(fields)) {
      if (SENSITIVE.test(k)) out[k] = '[redacted]';
      else if (typeof v === 'string' && v.length > MAX_STRING) out[k] = v.length;
      else out[k] = v;
    }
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
