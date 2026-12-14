import { describe, expect, it } from "vitest";
import { canRun, visibleModes, type SafetyMode } from "./model";

const modes: SafetyMode[] = ["safe", "intrusive", "destructive"];

const modeRank: Record<SafetyMode, number> = {
  safe: 0,
  intrusive: 1,
  destructive: 2,
};

function expectSameModes(actual: SafetyMode[], expected: SafetyMode[]): void {
  expect(actual).toHaveLength(expected.length);
  expect(new Set(actual)).toEqual(new Set(expected));
}

describe("SafetyMode visibility", () => {
  it("shows only safe variants in safe mode", () => {
    expectSameModes(visibleModes("safe"), ["safe"]);
    expect(canRun("intrusive", "safe")).toBe(false);
    expect(canRun("destructive", "safe")).toBe(false);
  });

  it("shows safe and intrusive variants in intrusive mode", () => {
    expectSameModes(visibleModes("intrusive"), ["safe", "intrusive"]);
    expect(canRun("safe", "intrusive")).toBe(true);
    expect(canRun("intrusive", "intrusive")).toBe(true);
    expect(canRun("destructive", "intrusive")).toBe(false);
  });

  it("shows every variant in destructive mode", () => {
    expectSameModes(visibleModes("destructive"), ["safe", "intrusive", "destructive"]);
    for (const variant of modes) {
      expect(canRun(variant, "destructive")).toBe(true);
    }
  });

  it("never runs a variant above the active mode", () => {
    for (const current of modes) {
      for (const variant of modes) {
        expect(canRun(variant, current)).toBe(modeRank[variant] <= modeRank[current]);
      }
    }
  });

  it("hides exactly the variants the active mode cannot run", () => {
    for (const current of modes) {
      const runnable = modes.filter((variant) => canRun(variant, current));
      expectSameModes(visibleModes(current), runnable);
    }
  });
});
