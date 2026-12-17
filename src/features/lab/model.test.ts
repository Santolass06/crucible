import { describe, expect, it } from "vitest";
import type { LabCatalogEntry, LabImagePlan, LabProgress, LabRuntimeLimits } from "../../platform/api";
import {
  canStartVariant,
  destructiveLabel,
  destructiveTone,
  filterLabs,
  formatLimits,
  imageDigestLabel,
  imagePlanStatus,
  LAB_LOCAL_NOTE,
  LAB_SAFETY_NOTE,
  progressItems,
  resultLabel,
  statusLabel,
  trackOptions,
  variantLabel,
} from "./model";

const labs: LabCatalogEntry[] = [
  {
    id: "reflected-xss",
    source: "embedded",
    version: null,
    userSuppliedMedia: false,
    licenseNotice: null,
    title: "Reflected XSS",
    conceptId: "web.xss.reflected",
    track: "Web & API",
    tier: "T1",
    catalogTier: 1,
    difficulty: "beginner",
    effort: "S",
    timeMinutes: 30,
    recommended: true,
    prerequisites: [],
    cves: [],
    cvss: null,
    kev: false,
    category: "web",
    summary: "Output encoding",
    destructive: "none",
    crashExpected: false,
    warning: null,
    targetKind: "build",
    runtimeState: "ready",
    runtimeNote: "Podman 6.2.1",
  },
  {
    id: "php2shell",
    source: "embedded",
    version: null,
    userSuppliedMedia: false,
    licenseNotice: null,
    title: "PHP2Shell",
    conceptId: "web.memory.php2shell",
    track: "Web & API",
    tier: "T2",
    catalogTier: 1,
    difficulty: "advanced",
    effort: "M",
    timeMinutes: 90,
    recommended: false,
    prerequisites: [],
    cves: ["CVE-2026-109618"],
    cvss: 9.8,
    kev: true,
    category: "web",
    summary: "OOM worker reuse",
    destructive: "availability",
    crashExpected: true,
    warning: "OOM contained by cgroups",
    targetKind: "image",
    runtimeState: "ready",
    runtimeNote: "Podman 6.2.1",
  },
  {
    id: "stack-overflow",
    source: "embedded",
    version: null,
    userSuppliedMedia: false,
    licenseNotice: null,
    title: "Stack overflow",
    conceptId: "memory.stack.overflow",
    track: "Memory & Binary",
    tier: "T2",
    catalogTier: 1,
    difficulty: "intermediate",
    effort: "S",
    timeMinutes: 45,
    recommended: false,
    prerequisites: [],
    cves: [],
    cvss: null,
    kev: false,
    category: "memory",
    summary: "Bounds check",
    destructive: "none",
    crashExpected: false,
    warning: null,
    targetKind: "build",
    runtimeState: "ready",
    runtimeNote: "Podman 6.2.1",
  },
];

const plan: LabImagePlan = {
  labId: "php2shell",
  variant: "vulnerable",
  kind: "image",
  reference: "docker.io/library/php@sha256:60111400ff77bdc44fa79b4f072afe49a42abba71e0846ad496be4761dc9c11a",
  digest: "sha256:60111400ff77bdc44fa79b4f072afe49a42abba71e0846ad496be4761dc9c11a",
  local: false,
  approved: false,
  baseReference: null,
  baseDigest: null,
  baseLocal: false,
  built: false,
  canPull: true,
  canStart: false,
  note: "Image is not local; review the pinned digest and approve the pull.",
};

const buildPlan: LabImagePlan = {
  labId: "reflected-xss",
  variant: "vulnerable",
  kind: "build",
  reference: "localhost/crucible-lab-reflected-xss-vulnerable:local",
  digest: null,
  local: false,
  approved: true,
  baseReference: "docker.io/library/python@sha256:cacea6413405af7efdaae645a67f890109dc8a3b5f138162491a2e56e87306a8",
  baseDigest: "sha256:cacea6413405af7efdaae645a67f890109dc8a3b5f138162491a2e56e87306a8",
  baseLocal: true,
  built: false,
  canPull: false,
  canStart: true,
  note: "Pinned base image is local; start builds this variant offline with --pull=never.",
};

const limits: LabRuntimeLimits = {
  cpus: 0.5,
  memoryMb: 192,
  pids: 128,
  nofile: 1024,
  diskMb: 64,
  runtimeMaxSec: 600,
  stopTimeoutSec: 2,
};

describe("lab model", () => {
  it("states Safety Mode separation and local disposable targets", () => {
    expect(LAB_SAFETY_NOTE).toMatch(/separate isolated surface/i);
    expect(LAB_SAFETY_NOTE).toMatch(/never hides, stops, or gates/i);
    expect(LAB_LOCAL_NOTE).toMatch(/no real device is contacted/i);
  });

  it("filters the catalog by track, tier and query", () => {
    expect(trackOptions(labs)).toEqual(["Web & API", "Memory & Binary"]);
    expect(filterLabs(labs, "", "", "").map((lab) => lab.id)).toEqual([
      "reflected-xss",
      "php2shell",
      "stack-overflow",
    ]);
    expect(filterLabs(labs, "Web & API", "", "").map((lab) => lab.id)).toEqual([
      "reflected-xss",
      "php2shell",
    ]);
    expect(filterLabs(labs, "", "T2", "").map((lab) => lab.id)).toEqual(["php2shell", "stack-overflow"]);
    expect(filterLabs(labs, "", "", "cve-2026").map((lab) => lab.id)).toEqual(["php2shell"]);
    expect(filterLabs(labs, "", "", "bounds").map((lab) => lab.id)).toEqual(["stack-overflow"]);
    expect(filterLabs(labs, "Web & API", "T1", "missing")).toEqual([]);
  });

  it("labels destructive classes and results", () => {
    expect(destructiveLabel("availability")).toBe("Availability impact");
    expect(destructiveLabel("none")).toBe("Non-destructive");
    expect(destructiveTone("availability")).toBe("danger");
    expect(destructiveTone("secret_read")).toBe("warn");
    expect(destructiveTone("none")).toBe("neutral");
    expect(statusLabel("cleanup_failed")).toBe("Cleanup failed");
    expect(resultLabel("patched_held")).toBe("Patched control held");
    expect(variantLabel("patched")).toBe("Patched control");
  });

  it("tracks progress steps and limits", () => {
    const progress: LabProgress = {
      briefing: true,
      targetStarted: true,
      exploitRun: false,
      patchedControl: false,
      reset: false,
      isolationChecked: true,
    };
    const items = progressItems(progress);
    expect(items).toHaveLength(6);
    expect(items.find((item) => item.id === "briefing")?.done).toBe(true);
    expect(items.find((item) => item.id === "exploit")?.done).toBe(false);
    expect(items.find((item) => item.id === "isolation")?.done).toBe(true);
    expect(progressItems(null).every((item) => !item.done)).toBe(true);
    expect(formatLimits(limits)).toBe("0.5 CPU · 192 MB RAM · 128 PIDs · 600s wall clock");
  });

  it("describes image plans and digest approval state", () => {
    expect(imagePlanStatus(plan)).toBe("Needs approval");
    expect(imagePlanStatus({ ...plan, approved: true })).toBe("Pull approved");
    expect(imagePlanStatus({ ...plan, local: true })).toBe("Local");
    expect(imagePlanStatus(buildPlan)).toBe("Base local — builds on start");
    expect(imagePlanStatus({ ...buildPlan, built: true })).toBe("Built locally");
    expect(imageDigestLabel(plan)).toBe("sha256:60111400ff77bdc4…");
    expect(canStartVariant(plan, "ready")).toBe(false);
    expect(canStartVariant(buildPlan, "ready")).toBe(true);
    expect(canStartVariant(buildPlan, "runtime-missing")).toBe(false);
  });
});
