import { describe, expect, it } from "vitest";
import type { CveEntry } from "../../platform/api";
import {
  confidenceLabel,
  filterEntries,
  formatBytes,
  formatCvss,
  formatDate,
  formatVariantCount,
  reasonCopy,
  shortDigest,
  statusLabel,
  statusTone,
  validateTarget,
  variantModeTone,
} from "./model";

function entry(overrides: Partial<CveEntry> = {}): CveEntry {
  return {
    id: "CVE-2026-0001",
    title: "Fixture router authentication bypass",
    severity: "high",
    cvss: { version: "3.1", score: 8.1, vector: "CVSS:3.1/AV:N", source: "NVD" },
    kev: false,
    kevAdded: null,
    published: "2026-01-01",
    module: "web",
    deviceClass: "router",
    affected: {
      vendor: "Fixture",
      product: "Router",
      versions: "before 1.0",
      fixed: "1.0",
    },
    market: {
      wave: "widely-used",
      installedBase: "high",
      stillSupported: "true",
      prevalence: "Fixture prevalence.",
      prevalenceScore: 4,
      qualityScore: 3,
      rankScore: 11,
    },
    evidence: "behavioral",
    remediation: "Update.",
    falsePositive: "Baseline control.",
    patchedControl: "Patched control.",
    references: [{ type: "nvd", url: "https://example.invalid" }],
    variants: [],
    fixtures: {
      vulnerable: "fixtures/TEST/vulnerable.json",
      patched: "fixtures/TEST/patched.json",
      ambiguous: "fixtures/TEST/ambiguous.json",
    },
    ...overrides,
  };
}

describe("validateTarget", () => {
  it.each(["192.168.1.10", "192.168.1.10:8080", "127.0.0.1:1", "10.0.0.255:65535"])(
    "accepts %s",
    (target) => {
      expect(validateTarget(target)).toBe("");
    },
  );

  it.each([
    "",
    "http://192.168.1.10",
    "192.168.1.10/admin",
    "user@192.168.1.10",
    "[::1]:80",
    "192.168.1.10:0",
    "192.168.1.10:65536",
    "192.168.1.10:80:90",
    "192.168.1.999",
    "192.168.1",
    "host.local",
    "192.168.1.10 80",
  ])("rejects %s", (target) => {
    expect(validateTarget(target)).not.toBe("");
  });
});

describe("filterEntries", () => {
  const entries = [
    entry(),
    entry({
      id: "CVE-2026-0002",
      title: "Camera exposure",
      severity: "critical",
      module: "camera",
      kev: true,
      affected: { vendor: "Acme", product: "Camera", versions: "all", fixed: null },
    }),
  ];

  it("matches id, title and affected fields without case sensitivity", () => {
    expect(filterEntries(entries, { query: "acme", module: "all", severity: "all", kevOnly: false })).toHaveLength(1);
    expect(filterEntries(entries, { query: "cve-2026-0001", module: "all", severity: "all", kevOnly: false })[0]?.id).toBe(
      "CVE-2026-0001",
    );
    expect(filterEntries(entries, { query: "", module: "camera", severity: "all", kevOnly: false })).toHaveLength(1);
    expect(filterEntries(entries, { query: "", module: "all", severity: "critical", kevOnly: false })).toHaveLength(1);
    expect(filterEntries(entries, { query: "", module: "all", severity: "all", kevOnly: true })).toHaveLength(1);
    expect(filterEntries(entries, { query: "missing", module: "all", severity: "all", kevOnly: false })).toHaveLength(0);
  });
});

describe("result copy", () => {
  it("maps statuses and confidence without leaking target text", () => {
    expect(statusLabel("vulnerable")).toBe("Vulnerable");
    expect(statusLabel("safe")).toBe("Not vulnerable");
    expect(statusTone("safe")).toBe("safe");
    expect(statusTone("vulnerable")).toBe("danger");
    expect(confidenceLabel("confirmed")).toBe("Confirmed");
    expect(confidenceLabel("likely")).toBe("Likely");
  });

  it("maps known reasons and falls back for unknown codes", () => {
    expect(reasonCopy("fixed_behavior")).toContain("fixed behavior");
    expect(reasonCopy("baseline_timeout")).toContain("timed out");
    expect(reasonCopy("something_new")).toContain("unknown");
    expect(reasonCopy("<script>")).not.toContain("<script>");
  });

  it("maps variant modes to safety tones", () => {
    expect(variantModeTone("safe")).toBe("safe");
    expect(variantModeTone("intrusive")).toBe("lab");
    expect(variantModeTone("destructive")).toBe("danger");
  });
});

describe("format helpers", () => {
  it("formats values and falls back on invalid input", () => {
    expect(formatCvss(9.8)).toBe("9.8");
    expect(formatCvss(Number.NaN)).toBe("—");
    expect(formatDate("2017-05-06")).toBe("May 6, 2017");
    expect(formatDate("not-a-date")).toBe("not-a-date");
    expect(shortDigest("a".repeat(64))).toBe(`${"a".repeat(12)}…`);
    expect(formatBytes(2048)).toBe("2.0 KiB");
    expect(formatBytes(null)).toBe("—");
    expect(formatVariantCount(1)).toBe("1 variant");
    expect(formatVariantCount(2)).toBe("2 variants");
  });
});
