export type TerminalBuffer = {
  push: (sessionId: string, chunk: Uint8Array) => void;
  consume: (sessionId: string) => Uint8Array[];
  clear: (sessionId: string) => void;
};

export function createTerminalBuffer(maxChunks = 4096): TerminalBuffer {
  const buffers = new Map<string, Uint8Array[]>();
  const attached = new Set<string>();
  return {
    push(sessionId, chunk) {
      if (attached.has(sessionId)) return;
      const chunks = buffers.get(sessionId) ?? [];
      chunks.push(chunk);
      if (chunks.length > maxChunks) chunks.splice(0, chunks.length - maxChunks);
      buffers.set(sessionId, chunks);
    },
    consume(sessionId) {
      attached.add(sessionId);
      const chunks = buffers.get(sessionId) ?? [];
      buffers.delete(sessionId);
      return chunks;
    },
    clear(sessionId) {
      attached.delete(sessionId);
      buffers.delete(sessionId);
    },
  };
}
