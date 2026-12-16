import type { MsfModule, MsfPreset, MsfvenomPlan } from "../../platform/api";

export const MSF_RAW_CONSOLE_NOTE =
  "Raw msfconsole — not gated by Safety Mode. Modules are not filtered; the user chooses what to run.";

export const MSF_SAFETY_NOTE =
  "Safety Mode gates normal-app CVE content only. The lab, msfconsole, presets, msfvenom, sessions and user modules are separate surfaces.";

export const MSF_MODULE_WARNING =
  "User modules run with the same Metasploit privileges as msfconsole. Crucible does not filter, sandbox, preview, or control installed modules, and installing never runs them.";

export const MSF_LAB_NOTE =
  "Lab profile — separate from Safety Mode. Guided exercises use a disposable loopback target; the lab guard refuses public addresses and host interfaces.";

export const MSF_LAB_GUARD_MESSAGE =
  "the MSF lab profile only accepts the managed loopback target; public addresses and host interfaces are refused";

export const MSF_PRESET_NOTE =
  "Presets are inert command snippets. Nothing in a preset runs until you paste it into the raw console yourself.";

export function filterModules(modules: readonly MsfModule[], query: string): MsfModule[] {
  const needle = query.trim().toLowerCase();
  if (!needle) return [...modules];
  return modules.filter((module) =>
    [module.path, module.name, module.rank, module.disclosure]
      .join(" ")
      .toLowerCase()
      .includes(needle),
  );
}

export function presetText(preset: MsfPreset): string {
  return preset.commands.join("\n");
}

export function validateMsfLabTargetHost(input: string): string {
  if (input.length > 253 || Array.from(input).some((character) => character.charCodeAt(0) <= 32 || character.charCodeAt(0) === 127)) {
    return MSF_LAB_GUARD_MESSAGE;
  }
  if (input !== "127.0.0.1") return MSF_LAB_GUARD_MESSAGE;
  return "";
}

export function validateMsfLabTargetPort(input: string): string {
  const value = input.trim();
  if (!value) return "";
  if (!/^\d+$/.test(value) || Number(value) < 1 || Number(value) > 65535) {
    return "Use a port from 1 to 65535.";
  }
  return "";
}

export function validateLhost(input: string, needsHost: boolean): string {
  const value = input.trim();
  if (!needsHost) {
    return value ? "This payload does not take LHOST." : "";
  }
  if (!value) return "This payload requires LHOST.";
  if (/\s/.test(value) || value.includes("=")) {
    return "Enter one IPv4/IPv6 address or hostname without spaces.";
  }
  if (value.length > 253 || value.startsWith("-")) {
    return "Enter one IPv4/IPv6 address or hostname.";
  }
  return "";
}

export function validateLport(input: string): string {
  const value = input.trim();
  if (!/^\d+$/.test(value) || Number(value) < 1 || Number(value) > 65535) {
    return "LPORT must be between 1 and 65535.";
  }
  return "";
}

export function formatMsfvenomCommand(plan: MsfvenomPlan): string {
  return ["msfvenom", ...plan.args]
    .map((argument) => (/[\s"'=]/.test(argument) ? JSON.stringify(argument) : argument))
    .join(" ");
}

export function sessionInteractCommand(id: number): string {
  return `sessions -i ${id}`;
}

export function moduleRankLabel(rank: string): string {
  return rank ? rank.charAt(0).toUpperCase() + rank.slice(1) : "—";
}

export function payloadStatusLabel(status: string): string {
  if (status === "verified") return "Verified";
  if (status === "failed") return "Failed";
  if (status === "running") return "Running";
  return status;
}
