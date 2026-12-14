import type { JobRecord } from "../../platform/api";

const SAFE_ARGUMENT = /^[A-Za-z0-9_@%+=:,./-]+$/;

function quoteArgument(argument: string): string {
  if (!argument) return "''";
  if (SAFE_ARGUMENT.test(argument)) return argument;
  return `'${argument.replace(/'/g, "'\\''")}'`;
}

export function parseExtraArgs(input: string): string[] {
  const args: string[] = [];
  let current = "";
  let tokenStarted = false;
  let quote: "'" | '"' | null = null;

  for (let index = 0; index < input.length; index += 1) {
    const character = input[index];

    if (quote === "'") {
      if (character === "'") {
        quote = null;
      } else {
        current += character;
      }
      continue;
    }

    if (quote === '"') {
      if (character === '"') {
        quote = null;
        continue;
      }
      if (character === "\\") {
        if (index + 1 >= input.length) {
          throw new Error("Extra args end with a backslash inside double quotes");
        }
        index += 1;
        current += input[index];
        continue;
      }
      current += character;
      continue;
    }

    if (character === "'" || character === '"') {
      quote = character;
      tokenStarted = true;
      continue;
    }

    if (character === "\\") {
      if (index + 1 >= input.length) {
        throw new Error("Extra args end with a backslash");
      }
      index += 1;
      current += input[index];
      tokenStarted = true;
      continue;
    }

    if (/\s/.test(character)) {
      if (tokenStarted) {
        args.push(current);
        current = "";
        tokenStarted = false;
      }
      continue;
    }

    current += character;
    tokenStarted = true;
  }

  if (quote === "'") throw new Error("Extra args have an unclosed single quote");
  if (quote === '"') throw new Error("Extra args have an unclosed double quote");
  if (tokenStarted) args.push(current);

  return args;
}

export function capLines(lines: readonly string[], cap: number): string[] {
  if (cap <= 0) return [];
  if (lines.length <= cap) return [...lines];
  return lines.slice(lines.length - cap);
}

export function appendCapped(lines: readonly string[], line: string, cap: number): string[] {
  return capLines([...lines, line], cap);
}

export function jobElapsed(job: JobRecord, now: number): number {
  const end = job.finishedAt ?? now;
  return Math.max(0, end - job.startedAt);
}

export function formatArgs(args: readonly string[]): string {
  return args.map(quoteArgument).join(" ");
}

export function formatElapsed(milliseconds: number): string {
  const totalSeconds = Math.max(0, Math.floor(milliseconds / 1000));
  if (totalSeconds < 60) return `${totalSeconds}s`;
  const minutes = Math.floor(totalSeconds / 60);
  const seconds = totalSeconds % 60;
  if (minutes < 60) return `${minutes}m ${String(seconds).padStart(2, "0")}s`;
  const hours = Math.floor(minutes / 60);
  return `${hours}h ${String(minutes % 60).padStart(2, "0")}m`;
}

export function jobSummary(job: JobRecord): string {
  const command = [job.tool, formatArgs(job.args)].filter((part) => part.length > 0).join(" ");
  const state =
    job.status === "exited" && job.exitCode !== null ? `exited ${job.exitCode}` : job.status;
  return `${command} · ${state}`;
}
