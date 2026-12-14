export type SafetyMode = "safe" | "intrusive" | "destructive";

export function canRun(variant: SafetyMode, current: SafetyMode): boolean {
  if (variant === "safe") return true;
  if (variant === "intrusive") return current === "intrusive" || current === "destructive";
  return current === "destructive";
}

export function visibleModes(current: SafetyMode): SafetyMode[] {
  if (current === "safe") return ["safe"];
  if (current === "intrusive") return ["safe", "intrusive"];
  return ["safe", "intrusive", "destructive"];
}
