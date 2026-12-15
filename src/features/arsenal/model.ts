import type { ArsenalEntry, ArsenalPlan, ArsenalTemplate } from "../../platform/api";
import { canRun, type SafetyMode } from "../safety/model";

export const MAX_QUERY_LENGTH = 256;

const EMPTY_VALUE = "—";
const IMPORTED_AT_FORMAT = new Intl.DateTimeFormat("en-US", {
  year: "numeric",
  month: "short",
  day: "numeric",
  timeZone: "UTC",
});

function hasControlCharacter(value: string): boolean {
  for (const character of value) {
    const code = character.codePointAt(0) ?? 0;
    if (code <= 0x1f || (code >= 0x7f && code <= 0x9f)) return true;
  }
  return false;
}

export function formatCve(cve: readonly string[]): string {
  const seen = new Set<string>();
  const values: string[] = [];
  for (const raw of cve) {
    const value = raw.trim();
    if (!value) continue;
    const key = value.toUpperCase();
    if (seen.has(key)) continue;
    seen.add(key);
    values.push(value);
  }
  return values.length > 0 ? values.join(", ") : EMPTY_VALUE;
}

export function isImported(path: string, entries: readonly ArsenalEntry[]): boolean {
  if (!path) return false;
  return entries.some((entry) => entry.path === path);
}

export function formatImportedAt(importedAt: number): string {
  if (!Number.isFinite(importedAt) || importedAt <= 0) return EMPTY_VALUE;
  const date = new Date(importedAt);
  return Number.isNaN(date.getTime()) ? EMPTY_VALUE : IMPORTED_AT_FORMAT.format(date);
}

export function shortPath(path: string, maxLength = 56): string {
  const limit = Math.max(2, Math.floor(maxLength));
  if (path.length <= limit) return path;

  const segments = path.split("/").filter((segment) => segment.length > 0);
  let tail = segments[segments.length - 1] ?? path;
  for (let index = segments.length - 2; index >= 0; index -= 1) {
    const candidate = `${segments[index]}/${tail}`;
    if (candidate.length + 2 > limit) break;
    tail = candidate;
  }

  const shortened = `…/${tail}`;
  if (shortened.length <= limit) return shortened;
  return `…${shortened.slice(shortened.length - (limit - 1))}`;
}

export function validateQuery(query: string): string {
  if (hasControlCharacter(query)) return "Remove control characters from the search.";
  const trimmed = query.trim();
  if (!trimmed) return "Enter a search term.";
  if (Array.from(trimmed).length > MAX_QUERY_LENGTH) {
    return `Keep the search to ${MAX_QUERY_LENGTH} characters or fewer.`;
  }
  return "";
}

export function templateAllowed(template: ArsenalTemplate, mode: SafetyMode): boolean {
  return canRun(template.mode, mode);
}

export function visibleTemplates(
  templates: readonly ArsenalTemplate[],
  mode: SafetyMode,
): ArsenalTemplate[] {
  return templates.filter((template) => templateAllowed(template, mode));
}

export function riskLabel(risk: string): string {
  if (risk === "read-only") return "Read-only";
  if (risk === "credential") return "Credential";
  if (risk === "disruption") return "Disruption";
  return risk || "Unknown";
}

function isIpv4(value: string): boolean {
  const parts = value.split(".");
  return (
    parts.length === 4 &&
    parts.every((part) => /^\d{1,3}$/.test(part) && Number(part) >= 0 && Number(part) <= 255)
  );
}

function isIpv6(value: string): boolean {
  if (!value.includes(":") || value.includes("%") || !/^[0-9a-fA-F:]+$/.test(value)) return false;
  return value.includes("::") || value.split(":").length === 8;
}

export function validateTemplateVariable(name: string, raw: string): string {
  if (hasControlCharacter(raw)) return "Remove control characters.";
  const value = raw.trim();
  if (!value) return "Enter a value.";
  if (name === "IP" || name === "GW") {
    if (!isIpv4(value) && !isIpv6(value)) return "Enter an IPv4 or IPv6 address.";
    return "";
  }
  if (name === "PORT") {
    if (!/^\d+$/.test(value) || Number(value) < 1 || Number(value) > 65535) {
      return "Enter a port from 1 to 65535.";
    }
    return "";
  }
  if (name === "MAC") {
    if (
      !/^(?:[0-9a-fA-F]{2}:){5}[0-9a-fA-F]{2}$/.test(value) &&
      !/^(?:[0-9a-fA-F]{2}-){5}[0-9a-fA-F]{2}$/.test(value)
    ) {
      return "Enter a MAC like aa:bb:cc:dd:ee:ff.";
    }
    return "";
  }
  if (name === "MASK") {
    if (!/^\d+$/.test(value) || Number(value) > 32) return "Enter a prefix length from 0 to 32.";
    return "";
  }
  if (name === "USER") {
    if (Array.from(value).length > 64 || value.startsWith("-") || /\s/.test(value)) {
      return "Enter 1 to 64 characters without whitespace.";
    }
    return "";
  }
  return "Unsupported variable.";
}

export function validateTemplateInputs(
  template: ArsenalTemplate,
  values: Record<string, string>,
): Record<string, string> {
  const errors: Record<string, string> = {};
  for (const variable of template.variables) {
    const error = validateTemplateVariable(variable, values[variable] ?? "");
    if (error) errors[variable] = error;
  }
  return errors;
}

export function formatArsenalCommand(plan: Pick<ArsenalPlan, "tool" | "args">): string {
  return [plan.tool, ...plan.args].join(" ");
}
