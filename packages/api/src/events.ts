export type EventName = 'scan_started' | 'scan_finished' | 'email_captured' | 'fix_clicked';

/** Props are small numbers, booleans or fixed words: never a URL, address or email. */
export type EventProps = Record<string, string | number | boolean>;

export interface EventSink {
  emit(name: EventName, props?: EventProps): void;
}

export const noopEventSink: EventSink = { emit() {} };
