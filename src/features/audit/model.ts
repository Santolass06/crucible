import type { Tone } from "../../components/Badge";
import type {
  AuditFinding,
  AuditLevel,
  AuditStatus,
  CveSeverity,
} from "../../platform/api";
import type { SafetyMode } from "../safety/model";

export const AUDIT_LEVELS: AuditLevel[] = ["safe", "intrusive", "destructive"];

export const AUDIT_LEVEL_LABELS: Record<AuditLevel, string> = {
  safe: "Safe",
  intrusive: "Intrusive",
  destructive: "Destructive",
};

export const AUDIT_LEVEL_DESCRIPTIONS: Record<AuditLevel, string> = {
  safe: "Read-only fingerprints, curated checks and configuration findings. No POST, credential attempt or configuration change.",
  intrusive:
    "Safe checks plus reviewed intrusive variants only on devices explicitly marked in review. Requires global Safety Mode of at least Intrusive and the Intrusive audit level.",
  destructive:
    "Not shipped: no reviewed destructive home-audit checks are shipped, so availability proofs are unavailable.",
};

const LEVEL_RANK: Record<AuditLevel, number> = {
  safe: 0,
  intrusive: 1,
  destructive: 2,
};

const MODE_RANK: Record<SafetyMode, number> = {
  safe: 0,
  intrusive: 1,
  destructive: 2,
};

const STATUS_TONES: Record<AuditStatus, Tone> = {
  review: "info",
  running: "accent",
  completed: "safe",
  "aborted-link-lost": "warn",
  "aborted-scope": "warn",
  failed: "danger",
};

const STATUS_LABELS: Record<AuditStatus, string> = {
  review: "Review",
  running: "Running",
  completed: "Completed",
  "aborted-link-lost": "Aborted · link lost",
  "aborted-scope": "Aborted · scope changed",
  failed: "Failed",
};

export function auditLevelAllowed(level: AuditLevel, mode: SafetyMode): boolean {
  return LEVEL_RANK[level] <= MODE_RANK[mode];
}

export function auditLevelShipped(level: AuditLevel): boolean {
  return level !== "destructive";
}

export function intrusiveCount(
  intrusiveDeviceIds: Iterable<string>,
  selectedDeviceIds: Iterable<string>,
): number {
  const selected = new Set(selectedDeviceIds);
  let count = 0;
  for (const id of intrusiveDeviceIds) {
    if (selected.has(id)) count += 1;
  }
  return count;
}

export function auditLevelLabel(level: AuditLevel): string {
  return AUDIT_LEVEL_LABELS[level];
}

export function auditStatusLabel(status: AuditStatus): string {
  return STATUS_LABELS[status];
}

export function auditStatusTone(status: AuditStatus): Tone {
  return STATUS_TONES[status];
}

export function exposureLabel(exposure: AuditFinding["exposure"]): string {
  return exposure === "upnp-exposed" ? "UPnP-exposed" : "LAN-only";
}

export function findingCounts(findings: readonly AuditFinding[]): Record<CveSeverity, number> {
  const counts: Record<CveSeverity, number> = {
    critical: 0,
    high: 0,
    medium: 0,
    low: 0,
    info: 0,
  };
  for (const finding of findings) {
    counts[finding.severity] += 1;
  }
  return counts;
}

export function findingTone(severity: CveSeverity): Tone {
  if (severity === "critical") return "danger";
  if (severity === "high") return "warn";
  if (severity === "medium") return "accent";
  if (severity === "low") return "info";
  return "neutral";
}

export function selectedCount(deviceIds: ReadonlySet<string>): number {
  return deviceIds.size;
}

export function defaultSelectedDevices(
  devices: Array<{ id: string; isGateway: boolean; isSelf: boolean; deviceClass: string }>,
): Set<string> {
  return new Set(
    devices
      .filter((device) => !device.isSelf && (device.isGateway || device.deviceClass !== "unknown"))
      .map((device) => device.id),
  );
}
