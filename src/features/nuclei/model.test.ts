import { describe, expect, it } from "vitest";
import type { NucleiFinding } from "../../platform/api";
import {
  SEVERITIES,
  capLines,
  formatFindingCount,
  severityTone,
  toggleSeverity,
  type Severity,
} from "./model";

describe("SEVERITIES", () => {
  it("lists every selectable severity from info to critical", () => {
    expect(SEVERITIES).toEqual(["info", "low", "medium", "high", "critical"]);
  });
});

describe("severityTone", () => {
  it.each<[NucleiFinding["severity"], string]>([
    ["info", "neutral"],
    ["low", "info"],
    ["medium", "accent"],
    ["high", "warn"],
    ["critical", "danger"],
    ["unknown", "neutral"],
  ])("maps %s to the %s tone", (severity, tone) => {
    expect(severityTone(severity)).toBe(tone);
  });
});

describe("toggleSeverity", () => {
  it("adds a severity in canonical order", () => {
    expect(toggleSeverity(["info"], "high")).toEqual(["info", "high"]);
    expect(toggleSeverity(["critical"], "low")).toEqual(["low", "critical"]);
  });

  it("removes a selected severity", () => {
    expect(toggleSeverity([...SEVERITIES], "medium")).toEqual([
      "info",
      "low",
      "high",
      "critical",
    ]);
    expect(toggleSeverity(["low"], "low")).toEqual([]);
  });

  it("does not mutate the input", () => {
    const selected: readonly Severity[] = Object.freeze(["info", "medium"] as Severity[]);
    expect(toggleSeverity(selected, "critical")).toEqual(["info", "medium", "critical"]);
    expect(selected).toEqual(["info", "medium"]);
  });

  it("normalizes duplicates and unknown runtime values to the canonical list", () => {
    const duplicated = ["high", "info", "high"] as Severity[];
    expect(toggleSeverity(duplicated, "low")).toEqual(["info", "low", "high"]);
    expect(toggleSeverity(["bogus"] as unknown as Severity[], "info")).toEqual(["info"]);
  });
});

describe("formatFindingCount", () => {
  it("uses singular and plural labels", () => {
    expect(formatFindingCount(0)).toBe("0 findings");
    expect(formatFindingCount(1)).toBe("1 finding");
    expect(formatFindingCount(2)).toBe("2 findings");
  });

  it("formats large counts and truncates fractions", () => {
    expect(formatFindingCount(1_200)).toBe("1,200 findings");
    expect(formatFindingCount(3.9)).toBe("3 findings");
  });

  it("normalizes invalid counts to zero", () => {
    expect(formatFindingCount(-1)).toBe("0 findings");
    expect(formatFindingCount(Number.NaN)).toBe("0 findings");
    expect(formatFindingCount(Number.POSITIVE_INFINITY)).toBe("0 findings");
  });
});

describe("capLines", () => {
  it("keeps the newest lines up to the cap", () => {
    expect(capLines(["a", "b", "c"], 2)).toEqual(["b", "c"]);
    expect(capLines(["a", "b"], 2)).toEqual(["a", "b"]);
  });

  it("returns a copy and handles non-positive caps", () => {
    const source = ["a"];
    const copy = capLines(source, 4);
    copy.push("b");
    expect(source).toEqual(["a"]);
    expect(capLines(["a"], 0)).toEqual([]);
    expect(capLines(["a"], -1)).toEqual([]);
  });

  it("keeps a two-thousand-line window", () => {
    const lines = Array.from({ length: 2_000 }, (_, index) => `line-${index}`);
    const capped = capLines([...lines, "line-2000"], 2_000);
    expect(capped).toHaveLength(2_000);
    expect(capped[0]).toBe("line-1");
    expect(capped[capped.length - 1]).toBe("line-2000");
  });
});
