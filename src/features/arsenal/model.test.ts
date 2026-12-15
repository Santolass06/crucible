import { describe, expect, it } from "vitest";
import type { ArsenalEntry } from "../../platform/api";
import {
  MAX_QUERY_LENGTH,
  formatCve,
  formatImportedAt,
  isImported,
  riskLabel,
  shortPath,
  validateQuery,
  validateTemplateInputs,
  validateTemplateVariable,
  visibleTemplates,
  formatArsenalCommand,
} from "./model";

function entry(overrides: Partial<ArsenalEntry> = {}): ArsenalEntry {
  return {
    id: "entry-1",
    title: "Demo entry",
    path: "exploits/linux/local/1.c",
    source: "searchsploit",
    cve: ["CVE-2020-0001"],
    importedAt: Date.UTC(2026, 0, 15, 12, 0, 0),
    notes: "",
    ...overrides,
  };
}

describe("formatCve", () => {
  it("joins trimmed identifiers in their original order", () => {
    expect(formatCve([" CVE-2020-0001 ", "CVE-2020-0002"])).toBe(
      "CVE-2020-0001, CVE-2020-0002",
    );
  });

  it("drops empty and duplicate identifiers", () => {
    expect(formatCve(["CVE-2020-0001", "cve-2020-0001", "", "   "])).toBe("CVE-2020-0001");
  });

  it("returns a placeholder when no identifier is present", () => {
    expect(formatCve([])).toBe("—");
    expect(formatCve(["", "  "])).toBe("—");
  });
});

describe("isImported", () => {
  it("matches an entry by exact path", () => {
    const entries = [entry(), entry({ id: "entry-2", path: "exploits/linux/local/2.c" })];
    expect(isImported("exploits/linux/local/2.c", entries)).toBe(true);
    expect(isImported("exploits/linux/local/3.c", entries)).toBe(false);
    expect(isImported("exploits/linux/local/2.c", [])).toBe(false);
  });

  it("does not match a different path case or an empty path", () => {
    const entries = [entry({ path: "exploits/linux/local/1.c" })];
    expect(isImported("exploits/Linux/local/1.c", entries)).toBe(false);
    expect(isImported("", entries)).toBe(false);
    expect(isImported("", [entry({ path: "" })])).toBe(false);
  });
});

describe("formatImportedAt", () => {
  it("formats a positive millisecond timestamp", () => {
    expect(formatImportedAt(Date.UTC(2026, 0, 15, 12, 0, 0))).toBe("Jan 15, 2026");
  });

  it("returns a placeholder for missing or invalid timestamps", () => {
    expect(formatImportedAt(0)).toBe("—");
    expect(formatImportedAt(-1)).toBe("—");
    expect(formatImportedAt(Number.NaN)).toBe("—");
    expect(formatImportedAt(Number.POSITIVE_INFINITY)).toBe("—");
  });
});

describe("shortPath", () => {
  it("leaves a path that already fits unchanged", () => {
    expect(shortPath("exploits/linux/local/1.c", 64)).toBe("exploits/linux/local/1.c");
    expect(shortPath("", 8)).toBe("");
  });

  it("keeps the trailing segments that identify the entry", () => {
    const path = "exploits/linux/local/12345.c";
    const shortened = shortPath(path, 24);
    expect(shortened).toBe("…/linux/local/12345.c");
    expect(shortened.length).toBeLessThanOrEqual(24);
    expect(shortened.endsWith("12345.c")).toBe(true);
  });

  it("bounds a long single segment to the requested length", () => {
    const shortened = shortPath("x".repeat(100), 20);
    expect(shortened).toHaveLength(20);
    expect(shortened.startsWith("…")).toBe(true);
  });

  it("uses the default limit for an ordinary exploit path", () => {
    expect(shortPath("exploits/linux/local/1.c")).toBe("exploits/linux/local/1.c");
  });
});

describe("validateQuery", () => {
  it("accepts a trimmed query", () => {
    expect(validateQuery("apache 2.4")).toBe("");
    expect(validateQuery("  CVE-2021-41773  ")).toBe("");
  });

  it("rejects an empty or whitespace-only query", () => {
    expect(validateQuery("")).toBe("Enter a search term.");
    expect(validateQuery("   ")).toBe("Enter a search term.");
  });

  it("rejects control characters", () => {
    expect(validateQuery("apache\n2.4")).toBe("Remove control characters from the search.");
    expect(validateQuery("apache\u0000")).toBe("Remove control characters from the search.");
    expect(validateQuery("apache\u007f")).toBe("Remove control characters from the search.");
    expect(validateQuery("apache\u0085")).toBe("Remove control characters from the search.");
  });

  it("enforces the maximum length after trimming", () => {
    expect(validateQuery("a".repeat(MAX_QUERY_LENGTH))).toBe("");
    expect(validateQuery(` ${"a".repeat(MAX_QUERY_LENGTH)} `)).toBe("");
    expect(validateQuery("a".repeat(MAX_QUERY_LENGTH + 1))).toBe(
      `Keep the search to ${MAX_QUERY_LENGTH} characters or fewer.`,
    );
  });

  it("counts characters rather than UTF-16 units", () => {
    expect(validateQuery("😀".repeat(MAX_QUERY_LENGTH))).toBe("");
    expect(validateQuery("😀".repeat(MAX_QUERY_LENGTH + 1))).toBe(
      `Keep the search to ${MAX_QUERY_LENGTH} characters or fewer.`,
    );
  });
});

describe("formatImportedAt bounds", () => {
  it("renders an invalid or far-future timestamp as an em dash", () => {
    expect(formatImportedAt(Number.MAX_SAFE_INTEGER)).toBe("—");
    expect(formatImportedAt(Number.NaN)).toBe("—");
  });
});

describe("template gating and validation", () => {
  const template = {
    schema: "crucible.arsenal/v1",
    id: "tcp-port-check",
    name: "TCP port check",
    description: "Read-only TCP connect check.",
    mode: "safe" as const,
    command: "nmap",
    args: ["-sT", "-Pn", "-p", "{PORT}", "{IP}"],
    variables: ["IP", "PORT"],
    requires: ["nmap"],
    risk: "read-only",
    timeoutMs: 60000,
    warning: null,
    references: ["https://nmap.org/book/man-briefoptions.html"],
  };

  it("filters templates by the current Safety Mode", () => {
    const intrusive = { ...template, id: "intrusive", mode: "intrusive" as const };
    const destructive = {
      ...template,
      id: "destructive",
      mode: "destructive" as const,
      warning: "Disruptive.",
    };
    expect(visibleTemplates([template, intrusive, destructive], "safe").map((item) => item.id)).toEqual([
      "tcp-port-check",
    ]);
    expect(
      visibleTemplates([template, intrusive, destructive], "intrusive").map((item) => item.id),
    ).toEqual(["tcp-port-check", "intrusive"]);
    expect(
      visibleTemplates([template, intrusive, destructive], "destructive").map((item) => item.id),
    ).toEqual(["tcp-port-check", "intrusive", "destructive"]);
  });

  it("validates typed template variables", () => {
    expect(validateTemplateVariable("IP", "192.168.1.10")).toBe("");
    expect(validateTemplateVariable("IP", "::1")).toBe("");
    expect(validateTemplateVariable("IP", "127.0.0.1;id")).toContain("IPv4 or IPv6");
    expect(validateTemplateVariable("IP", "localhost")).toContain("IPv4 or IPv6");
    expect(validateTemplateVariable("PORT", "443")).toBe("");
    expect(validateTemplateVariable("PORT", "0")).toContain("1 to 65535");
    expect(validateTemplateVariable("PORT", "65536")).toContain("1 to 65535");
    expect(validateTemplateVariable("MAC", "AA-BB-CC-DD-EE-FF")).toBe("");
    expect(validateTemplateVariable("MAC", "aa:bb:cc:dd:ee")).toContain("MAC");
    expect(validateTemplateVariable("MASK", "24")).toBe("");
    expect(validateTemplateVariable("MASK", "33")).toContain("0 to 32");
    expect(validateTemplateVariable("USER", "bob")).toBe("");
    expect(validateTemplateVariable("USER", "bob smith")).toContain("without whitespace");
    expect(validateTemplateVariable("USER", "bob\n")).toContain("control");
    expect(validateTemplateVariable("UNKNOWN", "x")).toContain("Unsupported");
  });

  it("reports every invalid template input and formats the command", () => {
    const errors = validateTemplateInputs(template, { IP: "999.1.1.1", PORT: "70000" });
    expect(Object.keys(errors).sort()).toEqual(["IP", "PORT"]);
    expect(validateTemplateInputs(template, { IP: "127.0.0.1", PORT: "80" })).toEqual({});
    expect(
      formatArsenalCommand({ tool: "nmap", args: ["-sT", "-p", "80", "127.0.0.1"] }),
    ).toBe("nmap -sT -p 80 127.0.0.1");
    expect(riskLabel("read-only")).toBe("Read-only");
    expect(riskLabel("disruption")).toBe("Disruption");
    expect(riskLabel("other")).toBe("other");
  });
});
