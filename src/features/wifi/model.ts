import type { Tone } from "../../components/Badge";
import type { SafetyMode } from "../safety/model";
import type { WifiAdapter, WifiSessionView } from "../../platform/api";

export type WifiAction = "scan" | "capture" | "deauth" | "wps" | "mac";

export type WifiCapabilities = {
  managed: boolean;
  monitor: boolean;
  injection: boolean;
  ap: boolean;
};

export const PHASE_LABELS: Record<string, string> = {
  host: "Host",
  preparing: "Preparing",
  isolated: "Isolated",
  monitor: "Monitor",
  running: "Running",
  stopping: "Stopping",
  restoring: "Restoring",
  recovering: "Recovering",
};

export const PHASE_TONES: Record<string, Tone> = {
  host: "neutral",
  preparing: "accent",
  isolated: "info",
  monitor: "info",
  running: "accent",
  stopping: "warn",
  restoring: "warn",
  recovering: "warn",
};

export const HANDSHAKE_STATUS_TONES: Record<string, Tone> = {
  verified: "safe",
  "no-handshake": "warn",
  unverified: "neutral",
};

export const CRACK_STATUS_TONES: Record<string, Tone> = {
  idle: "neutral",
  found: "safe",
  exhausted: "warn",
  cancelled: "neutral",
  failed: "danger",
};

export function phaseLabel(phase: string): string {
  return PHASE_LABELS[phase] ?? phase;
}

export function phaseTone(phase: string): Tone {
  return PHASE_TONES[phase] ?? "neutral";
}

export function capabilityMatrix(
  hasAdapter: boolean,
  session: WifiSessionView | null,
): WifiCapabilities {
  const active = Boolean(session?.active);
  const monitor = Boolean(active && session?.monitor);
  return {
    managed: hasAdapter,
    monitor,
    injection: Boolean(monitor && session?.injectionProven),
    ap: false,
  };
}

export function actionAllowed(
  action: WifiAction,
  capabilities: WifiCapabilities,
  mode: SafetyMode,
): boolean {
  if (action === "scan") return capabilities.managed;
  if (action === "capture") return capabilities.monitor;
  if (action === "mac") return capabilities.managed;
  return capabilities.monitor && capabilities.injection && mode === "destructive";
}

export function sharedMacAllowed(shared: boolean, capabilities: WifiCapabilities): boolean {
  return !shared || (capabilities.monitor && capabilities.injection);
}

export function maskMac(value: string): string {
  const normalized = normalizeMacInput(value);
  if (!normalized) return value;
  const parts = normalized.split(":");
  return `${parts[0]}:${parts[1]}:••:••:••:${parts[5]}`;
}

export function adapterFingerprint(adapter: WifiAdapter): string {
  const mac = adapter.permanentMac && adapter.permanentMac !== "00:00:00:00:00:00"
    ? adapter.permanentMac
    : adapter.mac;
  return `${mac}@${adapter.phy}@${adapter.usbPath}`;
}

export function selectedAdapterMatches(
  adapter: WifiAdapter,
  identity: { mac: string; phy: string; usbPath: string },
): boolean {
  return (
    adapter.phy === identity.phy &&
    adapter.usbPath === identity.usbPath &&
    (adapter.permanentMac === identity.mac || adapter.mac === identity.mac)
  );
}

export function normalizeMacInput(value: string): string | null {
  const parts = value.trim().split(":");
  if (parts.length !== 6) return null;
  if (parts.some((part) => !/^[0-9a-fA-F]{2}$/.test(part))) return null;
  return parts.map((part) => part.toLowerCase()).join(":");
}

export function isUnicastMac(value: string): boolean {
  const normalized = normalizeMacInput(value);
  if (!normalized || normalized === "00:00:00:00:00:00") return false;
  const first = Number.parseInt(normalized.slice(0, 2), 16);
  return (first & 1) === 0;
}

export function validateBssidInput(value: string): string {
  if (!normalizeMacInput(value)) return "BSSID must be a colon-separated MAC address.";
  if (!isUnicastMac(value)) return "BSSID must be a unicast non-zero MAC address.";
  return "";
}

export function validateChannelInput(value: number): string {
  if (!Number.isInteger(value) || value < 1 || value > 233) {
    return "Channel must be an integer between 1 and 233.";
  }
  return "";
}

export function validateDurationSeconds(value: number): string {
  if (!Number.isFinite(value) || value < 1 || value > 120) {
    return "Duration must be between 1 and 120 seconds.";
  }
  return "";
}

export function validateDeauthCount(value: number): string {
  if (!Number.isInteger(value) || value < 1 || value > 32) {
    return "Deauth count must be between 1 and 32.";
  }
  return "";
}

export function formatBytesShort(bytes: number): string {
  if (bytes < 1024) return `${bytes} B`;
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KiB`;
  return `${(bytes / (1024 * 1024)).toFixed(1)} MiB`;
}

export function capabilitySummary(capabilities: WifiCapabilities): string[] {
  const items: string[] = [];
  if (capabilities.managed) items.push("scan");
  if (capabilities.monitor) items.push("capture");
  if (capabilities.injection) items.push("injection");
  if (capabilities.ap) items.push("AP");
  return items;
}
