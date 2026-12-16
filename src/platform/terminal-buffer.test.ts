import { describe, expect, it } from "vitest";
import { createTerminalBuffer } from "./terminal-buffer";

describe("terminal event buffer", () => {
  it("keeps data emitted before a view attaches and replays it once", () => {
    const buffer = createTerminalBuffer(4);
    const first = new Uint8Array([1, 2]);
    const second = new Uint8Array([3]);
    buffer.push("session-1", first);
    buffer.push("session-1", second);
    expect(buffer.consume("session-1")).toEqual([first, second]);
    expect(buffer.consume("session-1")).toEqual([]);
    buffer.push("session-1", new Uint8Array([4]));
    expect(buffer.consume("session-1")).toEqual([]);
    buffer.clear("session-1");
    buffer.push("session-1", new Uint8Array([5]));
    expect(buffer.consume("session-1")).toEqual([new Uint8Array([5])]);
  });

  it("caps buffered chunks per session", () => {
    const buffer = createTerminalBuffer(2);
    buffer.push("session-2", new Uint8Array([1]));
    buffer.push("session-2", new Uint8Array([2]));
    buffer.push("session-2", new Uint8Array([3]));
    expect(buffer.consume("session-2")).toEqual([new Uint8Array([2]), new Uint8Array([3])]);
  });
});
