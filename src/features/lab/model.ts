import type { LabCatalogEntry, LabImagePlan, LabProgress, LabRuntimeLimits, LabSessionView } from "../../platform/api";

export const LAB_SAFETY_NOTE =
  "Safety Mode gates normal-app CVE content only. The lab is a separate isolated surface: Safety Mode never hides, stops, or gates a lab; every lab keeps its own destructive badge, stop and reset.";

export const LAB_LOCAL_NOTE =
  "Targets are local and disposable; no real device is contacted. Each lab runs in rootless Podman on an internal lab network with loopback-only published ports.";

export const LAB_MSF_NOTE =
  "The Metasploit lab profile is a separate surface from Safety Mode, with guided exercises and a disposable loopback target.";

export const DESTRUCTIVE_LABELS: Record<string, string> = {
  none: "Non-destructive",
  availability: "Availability impact",
  integrity: "Integrity impact",
  execution: "Execution",
  secret_read: "Secret read",
};

export const STATUS_LABELS: Record<string, string> = {
  running: "Running",
  stopped: "Stopped",
  reset: "Reset",
  replayed: "Replayed",
  failed: "Failed",
  cleanup_failed: "Cleanup failed",
};

export const RESULT_LABELS: Record<string, string> = {
  none: "No exploit run",
  exploited: "Exploit works",
  patched_held: "Patched control held",
  failed: "Check failed",
};

export function destructiveLabel(value: string): string {
  return DESTRUCTIVE_LABELS[value] ?? value;
}

export function destructiveTone(value: string): "neutral" | "warn" | "danger" {
  if (value === "none") return "neutral";
  if (value === "availability" || value === "execution") return "danger";
  return "warn";
}

export function statusLabel(value: string): string {
  return STATUS_LABELS[value] ?? value;
}

export function resultLabel(value: string): string {
  return RESULT_LABELS[value] ?? value;
}

export function variantLabel(value: string): string {
  if (value === "vulnerable") return "Vulnerable target";
  if (value === "patched") return "Patched control";
  return value;
}

export function trackOptions(labs: readonly LabCatalogEntry[]): string[] {
  const tracks: string[] = [];
  for (const lab of labs) {
    if (!tracks.includes(lab.track)) tracks.push(lab.track);
  }
  return tracks;
}

export function filterLabs(
  labs: readonly LabCatalogEntry[],
  track: string,
  tier: string,
  query: string,
): LabCatalogEntry[] {
  const needle = query.trim().toLowerCase();
  return labs.filter((lab) => {
    if (track && lab.track !== track) return false;
    if (tier && lab.tier !== tier) return false;
    if (!needle) return true;
    return [lab.id, lab.title, lab.summary, lab.track, lab.conceptId, ...lab.cves]
      .join(" ")
      .toLowerCase()
      .includes(needle);
  });
}

export type ProgressItem = {
  id: string;
  label: string;
  done: boolean;
};

export function progressItems(progress: LabProgress | null | undefined): ProgressItem[] {
  return [
    { id: "briefing", label: "Read the briefing", done: Boolean(progress?.briefing) },
    { id: "started", label: "Start the target", done: Boolean(progress?.targetStarted) },
    { id: "exploit", label: "Run the exploit", done: Boolean(progress?.exploitRun) },
    { id: "patched", label: "Confirm the patched control", done: Boolean(progress?.patchedControl) },
    { id: "isolation", label: "Verify isolation", done: Boolean(progress?.isolationChecked) },
    { id: "reset", label: "Reset and clean up", done: Boolean(progress?.reset) },
  ];
}

export function formatLimits(limits: LabRuntimeLimits): string {
  return `${limits.cpus} CPU · ${limits.memoryMb} MB RAM · ${limits.pids} PIDs · ${limits.runtimeMaxSec}s wall clock`;
}

export function imagePlanStatus(plan: LabImagePlan): string {
  if (plan.kind === "image") {
    if (!plan.reference) return "No pinned image";
    if (plan.local) return "Local";
    if (plan.approved) return "Pull approved";
    return "Needs approval";
  }
  if (plan.built) return "Built locally";
  if (plan.baseLocal) return "Base local — builds on start";
  return "Base needs approval";
}

export function imageDigestLabel(plan: LabImagePlan): string {
  const digest = plan.digest ?? plan.baseDigest;
  if (!digest) return "—";
  return digest.length > 24 ? `${digest.slice(0, 23)}…` : digest;
}

export function sessionLabTitle(sessions: readonly LabSessionView[], labId: string): string {
  return sessions.find((session) => session.labId === labId)?.labId ?? labId;
}

export function canStartVariant(plan: LabImagePlan | undefined, runtimeState: string): boolean {
  return Boolean(plan?.canStart) && runtimeState === "ready";
}

export function imageReviewChecklist(plan: LabImagePlan): string[] {
  const lines: string[] = [];
  if (plan.kind === "build") {
    lines.push("Base image digest is pinned; build runs offline with --pull=never.");
    lines.push("Start builds the vulnerable and patched variants separately with --no-cache.");
  } else {
    lines.push("Image reference is pinned by sha256 digest; start uses --pull=never.");
    lines.push("Pull happens only after this explicit confirmation.");
  }
  lines.push(plan.note);
  return lines;
}
