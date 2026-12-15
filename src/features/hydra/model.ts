import type { HydraFinding, HydraService } from "../../platform/api";

function hasControl(value: string): boolean {
  for (const character of value) {
    const code = character.codePointAt(0) ?? 0;
    if (code <= 0x1f || (code >= 0x7f && code <= 0x9f)) return true;
  }
  return false;
}

export function validateHydraTarget(input: string): string {
  if (hasControl(input)) return "Remove spaces and control characters.";
  const value = input.trim();
  if (!value) return "Enter one host or IP address.";
  if (/\s/.test(value)) return "Remove spaces and control characters.";
  if (value.length > 253 || value.startsWith("-")) return "Enter a valid IPv4 address or hostname.";
  if (value.includes(":")) {
    return /^\[?[0-9a-fA-F:]+\]?$/.test(value) ? "" : "Enter a valid IPv4 address or hostname.";
  }
  if (!/^[A-Za-z0-9.-]+$/.test(value) || value.startsWith(".") || value.endsWith(".") || value.includes("..")) {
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

export function validateHydraUsername(input: string): string {
  if (hasControl(input)) return "Use 1 to 64 characters without whitespace.";
  const value = input.trim();
  if (!value) return "Enter a username.";
  if (value.length > 64 || /\s/.test(value)) {
    return "Use 1 to 64 characters without whitespace.";
  }
  return "";
}

export function validateHydraPassword(input: string): string {
  if (!input) return "Enter a password.";
  if (Array.from(input).length > 128 || hasControl(input)) {
    return "Use 1 to 128 printable characters.";
  }
  return "";
}

export function validateHydraTasks(input: string): string {
  const value = input.trim();
  if (!/^\d+$/.test(value) || Number(value) < 1 || Number(value) > 16) {
    return "Use 1 to 16 tasks.";
  }
  return "";
}

export function validateHydraPort(input: string): string {
  if (hasControl(input)) return "Use a port from 1 to 65535.";
  const value = input.trim();
  if (!value) return "";
  if (!/^\d+$/.test(value) || Number(value) < 1 || Number(value) > 65535) {
    return "Use a port from 1 to 65535.";
  }
  return "";
}

export function redactHydraArgs(args: readonly string[]): string[] {
  const output: string[] = [];
  let redactNext = false;
  for (const argument of args) {
    if (redactNext) {
      output.push("[redacted]");
      redactNext = false;
      continue;
    }
    output.push(argument);
    if (argument === "-p") redactNext = true;
  }
  return output;
}

export function serviceById(
  services: readonly HydraService[],
  id: string,
): HydraService | undefined {
  return services.find((service) => service.id === id);
}

export function formatHydraFinding(finding: HydraFinding): string {
  return `${finding.service}://${finding.host}:${finding.port} · ${finding.login}`;
}
