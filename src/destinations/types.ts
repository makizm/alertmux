import type { DestinationRecord } from '../db.ts';

export interface Envelope {
  /** Mailbox to send as (MAIL FROM, or the fixed sender after policy). */
  from: string;
  to: string[];
}

export type DeliveryResult =
  | { kind: 'ok'; code: string; detail: string; upstreamId?: string }
  /** Temporary failure: try again. `retryAfterMs` overrides the backoff when the upstream told us when. */
  | { kind: 'retry'; code: string; detail: string; retryAfterMs?: number }
  | { kind: 'permanent'; code: string; detail: string };

export interface TestResult {
  ok: boolean;
  detail: string;
}

/** A place a message can be delivered to. New kinds (Teams, Slack, webhook) implement the same contract. */
export interface Destination {
  readonly record: DestinationRecord;
  /** Largest raw message this destination accepts, in bytes. */
  readonly maxMessageBytes: number;
  /**
   * Optional message check, run only when Settings → Delivery → "Check address headers" is on (at SMTP accept
   * time and before delivery): why this destination would reject the message, or null.
   */
  checkMessage?(envelope: Envelope, mime: Buffer): string | null;
  deliver(envelope: Envelope, mime: Buffer): Promise<DeliveryResult>;
  /** `address`: mailbox to check or send as. `to`: if set (mail destinations that support it), send a real test message there. */
  test(opts: { address?: string; to?: string }): Promise<TestResult>;
}

export function errorDetail(e: unknown): string {
  if (e instanceof Error) {
    const cause = (e as Error & { cause?: unknown }).cause;
    return cause instanceof Error ? `${e.message}: ${cause.message}` : e.message;
  }
  return String(e);
}
