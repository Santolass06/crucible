import type { CameradarExportView, CameradarReport } from "../../platform/api";

function hasControl(value: string): boolean {
  for (const character of value) {
    const code = character.codePointAt(0) ?? 0;
    if (code <= 0x1f || (code >= 0x7f && code <= 0x9f)) return true;
  }
  return false;
}

export function validateCameradarTarget(input: string): string {
  if (hasControl(input)) return "Remove spaces and control characters.";
  const value = input.trim();
  if (!value) return "Enter one IPv4 address or hostname.";
  if (/\s/.test(value)) return "Remove spaces and control characters.";
  if (value.length > 253 || value.startsWith("-") || value.startsWith(".") || value.endsWith(".") || value.includes("..")) {
    return "Enter a valid IPv4 address or hostname.";
  }
  if (!/^[A-Za-z0-9.-]+$/.test(value) || value.includes("/") || value.includes(":")) {
    return "Enter a valid IPv4 address or hostname.";
  }
  const labels = value.split(".");
  if (labels.some((label) => label.length > 63 || label.startsWith("-") || label.endsWith("-"))) {
    return "Enter a valid IPv4 address or hostname.";
  }
  if (/^[0-9.]+$/.test(value)) {
    const parts = value.split(".");
    if (parts.length !== 4 || parts.some((part) => !/^\d{1,3}$/.test(part) || Number(part) > 255)) {
      return "Enter a valid IPv4 address or hostname.";
    }
  }
  return "";
}

export function credentialCountLabel(report: CameradarReport): string {
  const cameras = report.cameras.length;
  const credentials = report.credentials.length;
  return `${cameras} camera${cameras === 1 ? "" : "s"} · ${credentials} credential${credentials === 1 ? "" : "s"}`;
}

export function exportSummary(view: CameradarExportView): string {
  return `${view.format === "json" ? "JSON" : "Markdown"} · ${view.redacted ? "redacted" : "local"} · ${view.path}`;
}

export function shortDigest(hash: string): string {
  return hash.length > 12 ? `${hash.slice(0, 12)}…` : hash;
}
