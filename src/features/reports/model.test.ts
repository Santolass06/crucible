import { describe, expect, it } from "vitest";
import { isProjectReportView, redactionLabel, reportFormatLabel, reportSummary, shortDigest } from "./model";

const view = {
  projectId: "scratch",
  format: "markdown",
  redacted: true,
  path: "/tmp/report.md",
  content: "# Report",
  sha256: "a".repeat(64),
  evidenceCount: 2,
  generatedAt: 100,
};

describe("reports model", () => {
  it("formats report labels and summaries", () => {
    expect(reportFormatLabel("markdown")).toBe("Markdown");
    expect(reportFormatLabel("json")).toBe("JSON");
    expect(reportFormatLabel("html")).toBe("html");
    expect(redactionLabel(true)).toBe("Share export (redacted)");
    expect(redactionLabel(false)).toBe("Local report");
    expect(reportSummary(view)).toBe("Markdown · Share export (redacted) · 2 evidence items");
    expect(shortDigest(view.sha256)).toBe("aaaaaaaaaaaa…");
  });

  it("guards report view shape", () => {
    expect(isProjectReportView(view)).toBe(true);
    expect(isProjectReportView(null)).toBe(false);
    expect(isProjectReportView({ ...view, evidenceCount: "two" })).toBe(false);
    expect(isProjectReportView({ ...view, generatedAt: undefined })).toBe(false);
  });
});
