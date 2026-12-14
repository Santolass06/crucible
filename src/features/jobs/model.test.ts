import { describe, expect, it } from "vitest";
import type { JobRecord } from "../../platform/api";
import {
  appendCapped,
  capLines,
  formatArgs,
  formatElapsed,
  jobElapsed,
  jobSummary,
  parseExtraArgs,
} from "./model";

function job(overrides: Partial<JobRecord> = {}): JobRecord {
  return {
    id: "job-1",
    projectId: "scratch",
    tool: "nmap",
    args: ["-sn", "127.0.0.1"],
    cwd: null,
    status: "running",
    exitCode: null,
    startedAt: 1_000,
    finishedAt: null,
    outputPath: null,
    ...overrides,
  };
}

describe("parseExtraArgs", () => {
  it("splits on whitespace and ignores empty input", () => {
    expect(parseExtraArgs("")).toEqual([]);
    expect(parseExtraArgs("  \t\n ")).toEqual([]);
    expect(parseExtraArgs("  -T4\t-F\n")).toEqual(["-T4", "-F"]);
  });

  it("keeps quoted values as a single argument", () => {
    expect(parseExtraArgs(`--script "http-title,http-headers" -p '80 443'`)).toEqual([
      "--script",
      "http-title,http-headers",
      "-p",
      "80 443",
    ]);
  });

  it("applies escapes outside quotes and inside double quotes", () => {
    expect(parseExtraArgs(String.raw`a\ b "c\"d"`)).toEqual(["a b", 'c"d']);
    expect(parseExtraArgs(String.raw`"a\\b"`)).toEqual(["a\\b"]);
  });

  it("keeps backslashes literal inside single quotes", () => {
    expect(parseExtraArgs(String.raw`'a\b'`)).toEqual(["a\\b"]);
  });

  it("does not expand variables, substitutions, or backticks", () => {
    expect(parseExtraArgs("$HOME `id` $(id)")).toEqual(["$HOME", "`id`", "$(id)"]);
  });

  it("records empty quoted arguments", () => {
    expect(parseExtraArgs(`--flag "" ''`)).toEqual(["--flag", "", ""]);
  });

  it("joins quoted text with adjacent bare text", () => {
    expect(parseExtraArgs(`--script=http-title --script='safe and intrusive' a''b`)).toEqual([
      "--script=http-title",
      "--script=safe and intrusive",
      "ab",
    ]);
  });

  it("rejects unclosed quotes", () => {
    expect(() => parseExtraArgs(`--script "safe`)).toThrow(/unclosed double quote/i);
    expect(() => parseExtraArgs("--script 'safe")).toThrow(/unclosed single quote/i);
  });

  it("rejects a trailing escape", () => {
    expect(() => parseExtraArgs("--script safe\\")).toThrow(/backslash/i);
    expect(() => parseExtraArgs(`"safe\\`)).toThrow(/backslash/i);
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
});

describe("appendCapped", () => {
  it("appends and drops the oldest line past the cap", () => {
    const source = ["a", "b"];
    expect(appendCapped(source, "c", 2)).toEqual(["b", "c"]);
    expect(appendCapped(["a"], "b", 5)).toEqual(["a", "b"]);
    expect(source).toEqual(["a", "b"]);
  });

  it("returns no lines for a non-positive cap", () => {
    expect(appendCapped(["a"], "b", 0)).toEqual([]);
  });

  it("keeps a two-thousand-line window", () => {
    const lines = Array.from({ length: 2_000 }, (_, index) => `line-${index}`);
    const appended = appendCapped(lines, "line-2000", 2_000);
    expect(appended).toHaveLength(2_000);
    expect(appended[0]).toBe("line-1");
    expect(appended[appended.length - 1]).toBe("line-2000");
  });
});

describe("jobElapsed", () => {
  it("uses the finish timestamp for a completed job", () => {
    expect(jobElapsed(job({ startedAt: 1_000, finishedAt: 4_500 }), 99_999)).toBe(3_500);
  });

  it("uses now while a job is running", () => {
    expect(jobElapsed(job({ startedAt: 1_000, finishedAt: null }), 4_500)).toBe(3_500);
  });

  it("never reports negative time", () => {
    expect(jobElapsed(job({ startedAt: 5_000, finishedAt: null }), 4_000)).toBe(0);
    expect(jobElapsed(job({ startedAt: 5_000, finishedAt: 2_000 }), 9_000)).toBe(0);
  });
});

describe("formatArgs", () => {
  it("leaves safe arguments unquoted", () => {
    expect(formatArgs([])).toBe("");
    expect(formatArgs(["-T4", "-F", "127.0.0.1", "192.0.2.0/24"])).toBe(
      "-T4 -F 127.0.0.1 192.0.2.0/24",
    );
  });

  it("quotes empty and spaced arguments", () => {
    expect(formatArgs([""])).toBe("''");
    expect(formatArgs(["a b"])).toBe("'a b'");
  });

  it("escapes single quotes for shell-like display", () => {
    expect(formatArgs(["it's"])).toBe("'it'\\''s'");
  });

  it("quotes shell metacharacters", () => {
    expect(formatArgs(["$(id)", "a;b"])).toBe("'$(id)' 'a;b'");
  });
});

describe("formatElapsed", () => {
  it("formats seconds, minutes, and hours", () => {
    expect(formatElapsed(0)).toBe("0s");
    expect(formatElapsed(999)).toBe("0s");
    expect(formatElapsed(1_000)).toBe("1s");
    expect(formatElapsed(65_000)).toBe("1m 05s");
    expect(formatElapsed(3_600_000)).toBe("1h 00m");
    expect(formatElapsed(-5)).toBe("0s");
  });
});

describe("jobSummary", () => {
  it("combines the tool, args, and status", () => {
    expect(jobSummary(job({ status: "exited", exitCode: 0 }))).toBe("nmap -sn 127.0.0.1 · exited 0");
    expect(jobSummary(job({ args: ["-p", "80 443"], status: "cancelled" }))).toBe(
      "nmap -p '80 443' · cancelled",
    );
    expect(jobSummary(job({ tool: "nmap", args: [] }))).toBe("nmap · running");
  });
});
