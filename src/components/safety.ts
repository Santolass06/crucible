import type { SafetyMode } from "../features/safety/model";
import type { IconName } from "./Icon";
import type { Tone } from "./Badge";

export const SAFETY_MODES: SafetyMode[] = ["safe", "intrusive", "destructive"];

export const SAFETY_TONES: Record<SafetyMode, Tone> = {
  safe: "safe",
  intrusive: "warn",
  destructive: "danger",
};

export const SAFETY_LABELS: Record<SafetyMode, string> = {
  safe: "Safe",
  intrusive: "Intrusive",
  destructive: "Destructive",
};

export const SAFETY_BADGES: Record<SafetyMode, string> = {
  safe: "SAFE",
  intrusive: "INTRUSIVE",
  destructive: "DESTRUCTIVE",
};

export const SAFETY_ICONS: Record<SafetyMode, IconName> = {
  safe: "circle-check",
  intrusive: "triangle-alert",
  destructive: "octagon-alert",
};

export const SAFETY_DESCRIPTIONS: Record<SafetyMode, string> = {
  safe: "Read-only probes, baselines, and version or firmware evidence.",
  intrusive: "Exercises the bug without permanent damage. Sessions are discarded.",
  destructive: "Availability-impacting demos and reviewed RCE proofs with a fixed command.",
};

export const SAFETY_SCOPE =
  "Safety Mode gates Crucible-authored CVE checks against real devices. The disposable lab, raw msfconsole, user MSF modules, and external tools are separate.";

export const SAFETY_NEVER_GATES = [
  "The disposable local lab",
  "Raw msfconsole and user modules",
  "External tools run from the Toolbox",
];
