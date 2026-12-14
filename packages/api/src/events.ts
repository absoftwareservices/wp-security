import type { Logger } from './logger.js';

export type EventName = 'scan_started' | 'scan_finished' | 'email_captured' | 'fix_clicked';

/** Props are small numbers, booleans or fixed words: never a URL, address or email. */
export type EventProps = Record<string, string | number | boolean>;

export interface EventSink {
  emit(name: EventName, props?: EventProps): void;
}

export const noopEventSink: EventSink = { emit() {} };

/**
 * Writes one `event` info line. Only the event name and boolean or number props
 * are kept: string props are dropped, since they could carry an address, URL or token.
 */
export function createLogEventSink(logger: Logger): EventSink {
  return {
    emit(name, props) {
      const fields: Record<string, number | boolean | string> = { name };
      for (const [k, v] of Object.entries(props ?? {})) {
        if (k !== 'name' && (typeof v === 'number' || typeof v === 'boolean')) fields[k] = v;
      }
      logger.info('event', fields);
    },
  };
}
