// Bound raw SSE event bytes before the EventSource parser buffers event fields.
// This is not a network-layer or total-process-memory limit.
// @security NIST SP 800-53 SC-5 / SI-10, OWASP ASVS L2 V5.1, CWE-400 / CWE-770.

export const MAX_SSE_EVENT_BYTES = 2 * 1024 * 1024;

/** Counts bytes until an SSE blank line, including CR, LF and CRLF separators. */
export class SseEventByteCounter {
  private size = 0;
  private hasLineContent = false;
  private pendingCR = false;
  constructor(private readonly maxBytes: number) {}

  public accept(chunk: Uint8Array): boolean {
    for (const byte of chunk) {
      if (this.pendingCR) {
        this.pendingCR = false;
        if (byte === 10) {
          if (++this.size > this.maxBytes) return false;
          this.finishLine();
          continue;
        }
        this.finishLine();
      }
      if (++this.size > this.maxBytes) return false;
      if (byte === 13) this.pendingCR = true;
      else if (byte === 10) this.finishLine();
      else this.hasLineContent = true;
    }
    return true;
  }

  private finishLine(): void {
    if (!this.hasLineContent) this.size = 0;
    this.hasLineContent = false;
  }
}

/** Preserve Response metadata while guarding SSE bytes and unexpected EOF/errors. */
export function limitSseResponse(response: Response, onDisconnect: () => void, maxBytes = MAX_SSE_EVENT_BYTES): Response {
  if (!response.body || response.status !== 200 ||
      !response.headers.get('content-type')?.toLowerCase().startsWith('text/event-stream')) return response;
  const counter = new SseEventByteCounter(maxBytes);
  const reader = response.body.getReader();
  let terminated = false;
  const disconnect = () => {
    if (!terminated) { terminated = true; onDisconnect(); }
  };
  const guarded = new ReadableStream<Uint8Array>({
    async pull(controller) {
      try {
        const { value, done } = await reader.read();
        if (terminated) return;
        if (done) {
          controller.close();
          disconnect(); // No silent EventSource reconnect using an old registry.
        } else if (!counter.accept(value)) {
          controller.error(new Error('SSE event exceeds configured size limit'));
          disconnect();
          void reader.cancel().catch(() => {});
        } else {
          controller.enqueue(value);
        }
      } catch (error) {
        if (!terminated) {
          controller.error(error);
          disconnect();
        }
      }
    },
    async cancel(reason) {
      terminated = true; // Intentional client close, not an upstream failure.
      await reader.cancel(reason);
    },
  });
  // A new Response loses url/redirected/type and would change SDK redirect logic.
  return new Proxy(response, {
    get(target, property) {
      if (property === 'body') return guarded;
      const value = Reflect.get(target, property, target) as unknown;
      return typeof value === 'function' ? value.bind(target) : value;
    },
  });
}
