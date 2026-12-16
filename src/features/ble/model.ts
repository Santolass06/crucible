import type { Tone } from "../../components/Badge";
import type { SafetyMode } from "../safety/model";
import { canRun } from "../safety/model";
import type { BlePrivacyLevel } from "../../platform/api";
import type {
  BleDeviceView,
  BleRunView,
  BleStatusView,
  FastPairPayload,
} from "../../platform/ble-api";

export const BLE_PRIVACY_LEVELS: {
  id: BlePrivacyLevel;
  label: string;
  summary: string;
}[] = [
  {
    id: "a",
    label: "A · Local only",
    summary:
      "No account-key persistence. HFP AG capture only for the active BLE lab target in Destructive mode; local 0600 WAV is deleted on stop unless explicitly kept; no upload.",
  },
  {
    id: "b",
    label: "B · Encrypted local recordings",
    summary:
      "No account-key persistence. Lab-only HFP AG capture; kept local recordings are encrypted at rest (.cruhfp, AES-256-CTR + HMAC-SHA256 with a local 0600 recording key); no upload.",
  },
  {
    id: "c",
    label: "C · Normal HFP + explicit upload",
    summary:
      "No account-key persistence. Lab or explicit normal-device HFP AG capture in Destructive mode; encrypted local recordings; optional single explicit HTTPS upload to a user-provided endpoint after per-run confirmation.",
  },
];

export function blePrivacySummary(level: BlePrivacyLevel): string {
  return BLE_PRIVACY_LEVELS.find((entry) => entry.id === level)?.summary ?? BLE_PRIVACY_LEVELS[0].summary;
}

export const ACCOUNT_KEY_NEVER_PERSISTED_NOTE =
  "Account and session keys are generated in memory, zeroized on drop and never persisted, logged, exported or uploaded at any privacy level.";

export const BLE_SAFETY_NOTE =
  "Passive scan and read-only GATT evidence work in any mode. One public-key KBP probe needs Intrusive or Destructive; the lab chain (bond, passkey, account-key write) needs Destructive and one named lab target.";

export const SIM_MODES: { id: string; label: string; description: string }[] = [
  { id: "vulnerable", label: "Vulnerable", description: "Accepts a public-key initial KBP outside pairing mode and returns a valid encrypted response." },
  { id: "patched", label: "Patched", description: "Rejects the initial KBP write with an ATT error." },
  { id: "write_ack_only", label: "Write-ACK only", description: "Acknowledges the ATT write but never notifies; must be Inconclusive, never Vulnerable." },
  { id: "extended_response", label: "Extended response", description: "Returns a type 0x02 response with two addresses." },
  { id: "requires_bond", label: "Requires bond", description: "Accepts the account key only after a completed bond and matching passkey." },
  { id: "no_model_id", label: "No Model ID characteristic", description: "Exposes Fast Pair GATT without FE2C1233." },
  { id: "account_only", label: "Account-only", description: "Ignores public-key KBP; suitable for an Inconclusive verdict." },
];

export function maskMac(address: string): string {
  const parts = address.split(":");
  if (parts.length !== 6) return "**:**:**:**:**:**";
  return `${parts[0]}:${parts[1]}:${parts[2]}:**:**:**`;
}

export function kindLabel(kind: string): string {
  if (kind === "passive") return "Passive evidence";
  if (kind === "probe") return "Active KBP probe";
  if (kind === "lab_chain") return "Lab chain";
  return kind;
}

export function verdictLabel(verdict: string): string {
  switch (verdict) {
    case "vulnerable":
      return "Vulnerable";
    case "patched":
      return "Patched";
    case "inconclusive":
      return "Inconclusive";
    case "not_applicable":
      return "Not applicable";
    case "evidence":
      return "Evidence only";
    case "error":
      return "Error";
    case "cancelled":
      return "Cancelled";
    case "completed":
      return "Chain completed";
    default:
      return verdict;
  }
}

export function verdictTone(verdict: string): Tone {
  switch (verdict) {
    case "vulnerable":
      return "danger";
    case "patched":
      return "safe";
    case "inconclusive":
      return "warn";
    case "not_applicable":
      return "neutral";
    case "evidence":
      return "info";
    case "completed":
      return "lab";
    default:
      return "danger";
  }
}

export function canRunKind(kind: "passive" | "probe" | "lab_chain", mode: SafetyMode): boolean {
  if (kind === "passive") return canRun("safe", mode);
  if (kind === "probe") return canRun("intrusive", mode);
  return canRun("destructive", mode);
}

export function requiredModeLabel(kind: "passive" | "probe" | "lab_chain"): string {
  if (kind === "passive") return "Safe";
  if (kind === "probe") return "Intrusive";
  return "Destructive";
}

export function fastPairSummary(payload: FastPairPayload | null): string {
  if (!payload) return "No Fast Pair service data";
  if (payload.kind === "discoverable") {
    return `Pairing mode · model 0x${payload.modelId.toString(16).toUpperCase().padStart(6, "0")}`;
  }
  if (payload.kind === "malformed") {
    return `Unknown Fast Pair format · ${payload.reason}`;
  }
  const segments: string[] = [];
  if (payload.accountFilter) {
    segments.push(`${payload.accountFilter.hideUi ? "Hidden" : "Shown"} account filter (${payload.accountFilter.bytes.length} B)`);
  }
  if (payload.salt) {
    segments.push(`salt ${payload.salt.map((byte) => byte.toString(16).padStart(2, "0")).join("")}`);
  }
  if (payload.battery) {
    segments.push(
      `battery L ${payload.battery.leftPercent}% · R ${payload.battery.rightPercent}% · case ${payload.battery.casePercent}%`,
    );
  }
  if (payload.modelId != null) {
    segments.push(`LE Audio model 0x${payload.modelId.toString(16).toUpperCase().padStart(6, "0")}`);
  }
  if (payload.capabilityMap != null) {
    segments.push(`capabilities 0x${payload.capabilityMap.toString(16).padStart(2, "0")}`);
  }
  if (payload.unknownFields.length > 0) {
    segments.push(`${payload.unknownFields.length} unknown field(s)`);
  }
  return segments.length > 0 ? segments.join(" · ") : "Versioned payload with no recognised fields";
}

export function pairingModeLabel(device: Pick<BleDeviceView, "fastPair">): string {
  if (device.fastPair?.kind === "discoverable") return "Pairing mode";
  if (device.fastPair?.kind === "versioned") return device.fastPair.accountFilter ? "Account data" : "Versioned advertisement";
  if (device.fastPair?.kind === "malformed") return "Unknown Fast Pair format";
  return "No Fast Pair data";
}

export function pairingModeTone(device: Pick<BleDeviceView, "fastPair">): Tone {
  if (device.fastPair?.kind === "discoverable") return "warn";
  if (device.fastPair?.kind === "versioned" && device.fastPair.accountFilter) return "info";
  if (device.fastPair?.kind === "malformed") return "danger";
  return "neutral";
}

export function filterBleDevices(devices: BleDeviceView[], query: string): BleDeviceView[] {
  const needle = query.trim().toLowerCase();
  if (!needle) return devices;
  return devices.filter((device) => {
    const haystack = [
      device.address,
      device.name ?? "",
      device.modelIdHex ?? "",
      device.modelName ?? "",
      device.addressType,
      pairingModeLabel(device),
    ]
      .join(" ")
      .toLowerCase();
    return haystack.includes(needle);
  });
}

export function sortDevicesByRssi(devices: BleDeviceView[]): BleDeviceView[] {
  return [...devices].sort((left, right) => (right.rssi ?? -999) - (left.rssi ?? -999));
}

export function formatRssi(rssi: number | null): string {
  return rssi == null ? "—" : `${rssi} dBm`;
}

export function formatHexBytes(bytes: number[]): string {
  return bytes.map((byte) => byte.toString(16).padStart(2, "0")).join(" ").toUpperCase();
}

export function parseModelIdInput(value: string): number | null {
  const trimmed = value.trim();
  if (!trimmed) return null;
  if (/^0x[0-9a-fA-F]{1,6}$/.test(trimmed)) {
    return Number.parseInt(trimmed.slice(2), 16);
  }
  if (/^[0-9]{1,8}$/.test(trimmed)) {
    const parsed = Number.parseInt(trimmed, 10);
    return parsed <= 0xffffff ? parsed : null;
  }
  if (/^[0-9a-fA-F]{6}$/.test(trimmed)) {
    return Number.parseInt(trimmed, 16);
  }
  return null;
}

export function validateFilterInput(
  key: string,
  salt: string,
  filter: string,
): string | null {
  const clean = (value: string) => value.replace(/[\s:-]/g, "");
  const keyHex = clean(key);
  const saltHex = clean(salt);
  const filterHex = clean(filter);
  if (!/^[0-9a-fA-F]{32}$/.test(keyHex)) return "Account key must be 16 bytes (32 hex digits).";
  if (!/^[0-9a-fA-F]{4}$/.test(saltHex)) return "Salt must be 2 bytes (4 hex digits).";
  if (!/^[0-9a-fA-F]{2,128}$/.test(filterHex) || filterHex.length % 2 !== 0) {
    return "Account key filter must be 1 to 64 bytes of hex.";
  }
  return null;
}

export function labRemainingSeconds(expiresAt: number, now: number): number {
  return Math.max(0, Math.ceil((expiresAt - now) / 1000));
}

export function runHeadline(run: BleRunView): string {
  return `${kindLabel(run.kind)} · ${verdictLabel(run.verdict)}`;
}

export function statusSummary(status: BleStatusView | null): string {
  if (!status) return "Reading adapter state…";
  if (!status.available) return status.bluezError ?? "Bluetooth adapter unavailable";
  const adapter = status.adapters[0];
  const parts = [`${status.adapters.length} adapter(s)`];
  if (adapter) parts.push(`${adapter.name}${adapter.powered === false ? " (powered off)" : ""}`);
  if (status.bluezVersion) parts.push(`BlueZ ${status.bluezVersion}`);
  return parts.join(" · ");
}
