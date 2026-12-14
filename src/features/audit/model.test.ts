import { describe, expect, it } from "vitest";
import {
  auditLevelAllowed,
  auditLevelShipped,
  auditStatusLabel,
  defaultSelectedDevices,
  exposureLabel,
  findingCounts,
  findingTone,
  intrusiveCount,
} from "./model";
import type { AuditFinding } from "../../platform/api";

const finding = (severity: AuditFinding["severity"]): AuditFinding => ({
  id: `finding-${severity}`,
  auditId: "audit-1",
  deviceId: "dev-1",
  sourceKey: `source-${severity}`,
  entryId: null,
  cve: null,
  category: "config",
  severity,
  confidence: "confirmed",
  status: "open",
  title: "Title",
  evidence: "Evidence",
  remediation: "Remediation",
  exposure: "lan",
  kev: false,
  firstSeen: 1,
  lastSeen: 1,
  retestOf: null,
});

describe("audit model", () => {
  it("bounds the audit level by the global Safety Mode", () => {
    expect(auditLevelAllowed("safe", "safe")).toBe(true);
    expect(auditLevelAllowed("intrusive", "safe")).toBe(false);
    expect(auditLevelAllowed("intrusive", "intrusive")).toBe(true);
    expect(auditLevelAllowed("destructive", "intrusive")).toBe(false);
    expect(auditLevelAllowed("destructive", "destructive")).toBe(true);
  });

  it("ships safe and intrusive levels, not destructive", () => {
    expect(auditLevelShipped("safe")).toBe(true);
    expect(auditLevelShipped("intrusive")).toBe(true);
    expect(auditLevelShipped("destructive")).toBe(false);
  });

  it("counts only selected intrusive devices", () => {
    expect(intrusiveCount(new Set(["camera", "printer"]), new Set(["gateway", "camera"]))).toBe(1);
    expect(intrusiveCount(["camera", "printer"], new Set(["gateway", "camera"]))).toBe(1);
    expect(intrusiveCount(new Set(["printer"]), new Set(["gateway", "camera"]))).toBe(0);
  });

  it("labels statuses and exposure", () => {
    expect(auditStatusLabel("aborted-link-lost")).toContain("link");
    expect(exposureLabel("upnp-exposed")).toBe("UPnP-exposed");
    expect(exposureLabel("lan")).toBe("LAN-only");
  });

  it("counts findings and maps tones", () => {
    const counts = findingCounts([
      finding("critical"),
      finding("critical"),
      finding("low"),
      finding("info"),
    ]);
    expect(counts).toEqual({ critical: 2, high: 0, medium: 0, low: 1, info: 1 });
    expect(findingTone("critical")).toBe("danger");
    expect(findingTone("high")).toBe("warn");
    expect(findingTone("low")).toBe("info");
  });

  it("selects gateways and known devices by default, never self", () => {
    const selected = defaultSelectedDevices([
      { id: "gateway", isGateway: true, isSelf: false, deviceClass: "router" },
      { id: "camera", isGateway: false, isSelf: false, deviceClass: "camera" },
      { id: "unknown", isGateway: false, isSelf: false, deviceClass: "unknown" },
      { id: "self", isGateway: false, isSelf: true, deviceClass: "unknown" },
    ]);
    expect([...selected]).toEqual(["gateway", "camera"]);
  });
});
