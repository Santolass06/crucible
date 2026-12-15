import type { ProjectReportView } from "../../platform/api";

export function reportFormatLabel(format: string): string {
  if (format === "json") return "JSON";
  if (format === "markdown" || format === "md") return "Markdown";
  return format;
}

export function redactionLabel(redacted: boolean): string {
  return redacted ? "Share export (redacted)" : "Local report";
}

export function shortDigest(hash: string): string {
  return hash.length > 12 ? `${hash.slice(0, 12)}…` : hash;
}

export function reportSummary(view: ProjectReportView): string {
  return `${reportFormatLabel(view.format)} · ${redactionLabel(view.redacted)} · ${view.evidenceCount} evidence item${view.evidenceCount === 1 ? "" : "s"}`;
}

export function isProjectReportView(value: unknown): value is ProjectReportView {
  if (!value || typeof value !== "object") return false;
  const candidate = value as Partial<ProjectReportView>;
  return (
    typeof candidate.projectId === "string" &&
    typeof candidate.format === "string" &&
    typeof candidate.redacted === "boolean" &&
    typeof candidate.path === "string" &&
    typeof candidate.content === "string" &&
    typeof candidate.sha256 === "string" &&
    typeof candidate.evidenceCount === "number" &&
    typeof candidate.generatedAt === "number"
  );
}
