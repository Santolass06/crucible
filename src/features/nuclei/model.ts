import type { Tone } from "../../components/Badge";
import type { NucleiFinding } from "../../platform/api";

export { capLines } from "../jobs/model";

export const SEVERITIES = ["info", "low", "medium", "high", "critical"] as const;

export type Severity = (typeof SEVERITIES)[number];

const SEVERITY_TONES: Record<NucleiFinding["severity"], Tone> = {
  info: "neutral",
  low: "info",
  medium: "accent",
  high: "warn",
  critical: "danger",
  unknown: "neutral",
};

export function severityTone(severity: NucleiFinding["severity"]): Tone {
  return SEVERITY_TONES[severity];
}

export function toggleSeverity(selected: readonly Severity[], severity: Severity): Severity[] {
  const chosen = new Set(selected);
  if (chosen.has(severity)) {
    chosen.delete(severity);
  } else {
    chosen.add(severity);
  }
  return SEVERITIES.filter((candidate) => chosen.has(candidate));
}

export function formatFindingCount(count: number): string {
  const normalized = Number.isFinite(count) && count > 0 ? Math.floor(count) : 0;
  return `${normalized.toLocaleString("en-US")} ${normalized === 1 ? "finding" : "findings"}`;
}
