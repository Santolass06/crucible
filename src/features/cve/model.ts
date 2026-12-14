import type { Tone } from "../../components/Badge";
import type {
  CveConfidence,
  CveDeviceClass,
  CveEntry,
  CveEvidenceKind,
  CveInstalledBase,
  CveModule,
  CveRunStatus,
  CveSeverity,
  CveStillSupported,
  CveWave,
} from "../../platform/api";
import type { SafetyMode } from "../safety/model";

export const SEVERITIES: CveSeverity[] = ["critical", "high", "medium", "low", "info"];
export const MODULES: CveModule[] = ["camera", "web", "lan", "smb", "rdp", "wifi", "ble", "msf"];

const SEVERITY_TONES: Record<CveSeverity, Tone> = {
  critical: "danger",
  high: "warn",
  medium: "accent",
  low: "info",
  info: "neutral",
};

const MODULE_LABELS: Record<CveModule, string> = {
  lan: "LAN",
  smb: "SMB",
  rdp: "RDP",
  wifi: "WiFi",
  ble: "BLE",
  camera: "Camera",
  web: "Web",
  msf: "Metasploit",
};

const DEVICE_CLASS_LABELS: Record<CveDeviceClass, string> = {
  router: "Router",
  camera: "Camera",
  "ble-audio": "BLE audio",
  "ble-lock": "BLE lock",
  ci: "CI server",
  web: "Web service",
  smb: "SMB host",
  rdp: "RDP host",
  nas: "NAS",
  wifi: "WiFi",
};

const WAVE_LABELS: Record<CveWave, string> = {
  "widely-used": "Widely used",
  "widely-used-catalog": "Widely used catalog",
  "current-kev": "Current KEV",
  "recent-candidates": "Recent candidates",
  "legacy-kev": "Legacy KEV",
  "legacy-lab": "Legacy lab",
};

const INSTALLED_BASE_LABELS: Record<CveInstalledBase, string> = {
  "very-high": "Very high",
  high: "High",
  "medium-high": "Medium-high",
  medium: "Medium",
  low: "Low",
  niche: "Niche",
};

const STILL_SUPPORTED_LABELS: Record<CveStillSupported, string> = {
  true: "Supported",
  false: "EOL / affected firmware",
  partial: "Partially supported",
};

const EVIDENCE_LABELS: Record<CveEvidenceKind, string> = {
  behavioral: "Behavioral",
  "behavioral-caveat": "Behavioral with caveat",
  fingerprint: "Fingerprint",
  "version-only": "Version only",
  "destructive-only": "Destructive only",
};

const VARIANT_MODE_LABELS: Record<SafetyMode, string> = {
  safe: "Safe",
  intrusive: "Intrusive",
  destructive: "Destructive",
};

const STATUS_TONES: Record<CveRunStatus, Tone> = {
  vulnerable: "danger",
  safe: "safe",
  unknown: "neutral",
  error: "danger",
  skipped: "neutral",
};

const STATUS_LABELS: Record<CveRunStatus, string> = {
  vulnerable: "Vulnerable",
  safe: "Not vulnerable",
  unknown: "Unknown",
  error: "Error",
  skipped: "Skipped",
};

const REASON_COPY: Record<string, string> = {
  vulnerable_behavior: "The probe matched the product-specific vulnerable behavior.",
  fixed_behavior: "The probe matched the documented fixed behavior after the product baseline.",
  baseline_mismatch: "The baseline did not identify the expected product or protected state.",
  baseline_already_exposed: "The baseline already exposed the protected content; the bypass is not attributable.",
  probe_no_match: "The response matched neither the vulnerable nor the fixed pattern.",
  baseline_unreachable: "The baseline connection failed. No conclusion.",
  baseline_timeout: "The baseline timed out. No conclusion.",
  baseline_too_large: "The baseline response exceeded the bounded size. No conclusion.",
  baseline_invalid_response: "The baseline was not a valid HTTP response. No conclusion.",
  probe_unreachable: "The probe connection failed. No conclusion.",
  probe_timeout: "The probe timed out. No conclusion.",
  probe_too_large: "The probe response exceeded the bounded size. No conclusion.",
  probe_invalid_response: "The probe was not a valid HTTP response. No conclusion.",
  mode_changed: "Safety Mode was lowered before the probe; the check stopped without a result.",
  demo_mode: "The demo backend did not send a live check.",
};

export type CveFilter = {
  query: string;
  module: CveModule | "all";
  severity: CveSeverity | "all";
  kevOnly: boolean;
};

export function severityTone(severity: CveSeverity): Tone {
  return SEVERITY_TONES[severity];
}

export function moduleLabel(module: CveModule): string {
  return MODULE_LABELS[module];
}

export function deviceClassLabel(deviceClass: CveDeviceClass): string {
  return DEVICE_CLASS_LABELS[deviceClass];
}

export function waveLabel(wave: CveWave): string {
  return WAVE_LABELS[wave];
}

export function installedBaseLabel(value: CveInstalledBase): string {
  return INSTALLED_BASE_LABELS[value];
}

export function stillSupportedLabel(value: CveStillSupported): string {
  return STILL_SUPPORTED_LABELS[value];
}

export function evidenceLabel(value: CveEvidenceKind): string {
  return EVIDENCE_LABELS[value];
}

export function variantModeLabel(mode: SafetyMode): string {
  return VARIANT_MODE_LABELS[mode];
}

export function variantModeTone(mode: SafetyMode): Tone {
  if (mode === "destructive") return "danger";
  if (mode === "intrusive") return "lab";
  return "safe";
}

export function statusTone(status: CveRunStatus): Tone {
  return STATUS_TONES[status];
}

export function statusLabel(status: CveRunStatus): string {
  return STATUS_LABELS[status];
}

export function reasonCopy(reason: string): string {
  return REASON_COPY[reason] ?? "No matching evidence; treat the result as unknown.";
}

export function filterEntries(entries: readonly CveEntry[], filter: CveFilter): CveEntry[] {
  const query = filter.query.trim().toLowerCase();
  return entries.filter((entry) => {
    if (filter.module !== "all" && entry.module !== filter.module) return false;
    if (filter.severity !== "all" && entry.severity !== filter.severity) return false;
    if (filter.kevOnly && !entry.kev) return false;
    if (!query) return true;
    const haystack = [
      entry.id,
      entry.title,
      entry.affected.vendor,
      entry.affected.product,
      entry.affected.versions,
    ]
      .join(" ")
      .toLowerCase();
    return haystack.includes(query);
  });
}

export function validateTarget(input: string): string {
  const value = input.trim();
  if (!value) return "Enter an IPv4 address, with an optional port.";
  if (value.length > 64) return "Keep the target to 64 characters or fewer.";
  if (Array.from(value).some((character) => {
    const code = character.charCodeAt(0);
    return code <= 0x20 || code === 0x7f;
  })) {
    return "Target cannot contain spaces or control characters.";
  }
  if (value.includes("://") || value.includes("@") || /[/?#]/.test(value)) {
    return "Enter an IPv4 address, not a URL, hostname or path.";
  }
  const separator = value.lastIndexOf(":");
  const host = separator >= 0 ? value.slice(0, separator) : value;
  const port = separator >= 0 ? value.slice(separator + 1) : "";
  if (host.includes(":")) return "IPv6 targets are not supported in M2B.";
  const octets = host.split(".");
  if (octets.length !== 4) return "Enter an IPv4 address with four octets.";
  for (const octet of octets) {
    if (!/^(0|[1-9]\d{0,2})$/.test(octet)) return "Each IPv4 octet must be 0 to 255.";
    if (Number(octet) > 255) return "Each IPv4 octet must be 0 to 255.";
  }
  if (separator >= 0) {
    if (!/^\d{1,5}$/.test(port)) return "Port must be a number from 1 to 65535.";
    const number = Number(port);
    if (number < 1 || number > 65535) return "Port must be a number from 1 to 65535.";
  }
  return "";
}

export function formatCvss(score: number): string {
  return Number.isFinite(score) ? score.toFixed(1) : "—";
}

const DATE_FORMAT = new Intl.DateTimeFormat("en-US", {
  year: "numeric",
  month: "short",
  day: "numeric",
  timeZone: "UTC",
});

export function formatDate(value: string): string {
  if (!value) return "—";
  const date = new Date(`${value}T00:00:00Z`);
  return Number.isNaN(date.getTime()) ? value : DATE_FORMAT.format(date);
}

export function formatTimestamp(value: number): string {
  if (!Number.isFinite(value) || value <= 0) return "—";
  const date = new Date(value);
  if (Number.isNaN(date.getTime())) return "—";
  return date.toLocaleString("en-US", {
    month: "short",
    day: "numeric",
    hour: "2-digit",
    minute: "2-digit",
  });
}

export function shortDigest(hash: string, length = 12): string {
  if (!hash) return "—";
  return hash.length <= length ? hash : `${hash.slice(0, length)}…`;
}

export function formatBytes(bytes: number | null): string {
  if (bytes === null || !Number.isFinite(bytes) || bytes < 0) return "—";
  if (bytes < 1024) return `${bytes} B`;
  return `${(bytes / 1024).toFixed(1)} KiB`;
}

export function confidenceLabel(confidence: CveConfidence): string {
  if (confidence === "confirmed") return "Confirmed";
  if (confidence === "likely") return "Likely";
  return "Unknown";
}

export function formatVariantCount(count: number): string {
  return `${count} ${count === 1 ? "variant" : "variants"}`;
}
