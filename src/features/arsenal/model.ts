import type { ArsenalEntry } from "../../platform/api";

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
