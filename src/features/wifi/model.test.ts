import { describe, expect, it } from "vitest";
import {
  actionAllowed,
  adapterFingerprint,
  capabilityMatrix,
  capabilitySummary,
  formatBytesShort,
  isUnicastMac,
  maskMac,
  normalizeMacInput,
  phaseLabel,
  sharedMacAllowed,
  validateBssidInput,
  validateChannelInput,
  validateDeauthCount,
  validateDurationSeconds,
} from "./model";
import type { WifiAdapter, WifiSessionView } from "../../platform/api";

function adapter(overrides: Partial<WifiAdapter> = {}): WifiAdapter {
  return {
    name: "wlan1",
    driver: "mt76x2u",
    bus: "usb",
    mac: "02:00:00:00:00:01",
    permanentMac: "00:c0:ca:00:00:01",
    phy: "phy0",
    usbPath: "usb2/2-1/2-1:1.0",
    modes: ["managed", "monitor"],
    internal: false,
    monitorSupported: true,
    netnsSupported: true,
    rfkillIndex: 2,
    rfkillSoft: false,
    rfkillHard: false,
    eligibleIsolated: true,
    eligibleShared: true,
    reason: null,
    ...overrides,
  };
}

function session(overrides: Partial<WifiSessionView> = {}): WifiSessionView {
  return {
    helperInstalled: true,
    active: true,
    shared: false,
    phase: "monitor",
    adapter: { mac: "00:c0:ca:00:00:01", phy: "phy0", usbPath: "usb2/2-1/2-1:1.0" },
    monitor: true,
    monitorAvailable: true,
    channel: 6,
    injectionProven: false,
    namespaceExists: true,
    stale: false,
    recovered: null,
    internalDefaultIntact: null,
    ...overrides,
  };
}

describe("wifi capability matrix", () => {
  it("shows only proven actions and hides deauth/WPS until injection is proven", () => {
    const managed = capabilityMatrix(true, session({ monitor: false, phase: "isolated", injectionProven: false }));
    expect(capabilitySummary(managed)).toEqual(["scan"]);
    expect(actionAllowed("scan", managed, "safe")).toBe(true);
    expect(actionAllowed("capture", managed, "safe")).toBe(false);
    expect(actionAllowed("deauth", managed, "destructive")).toBe(false);

    const monitor = capabilityMatrix(true, session());
    expect(capabilitySummary(monitor)).toEqual(["scan", "capture"]);
    expect(actionAllowed("capture", monitor, "safe")).toBe(true);
    expect(actionAllowed("deauth", monitor, "destructive")).toBe(false);

    const injection = capabilityMatrix(true, session({ injectionProven: true }));
    expect(capabilitySummary(injection)).toEqual(["scan", "capture", "injection"]);
    expect(actionAllowed("deauth", injection, "intrusive")).toBe(false);
    expect(actionAllowed("deauth", injection, "destructive")).toBe(true);
    expect(actionAllowed("wps", injection, "destructive")).toBe(true);
    expect(actionAllowed("scan", injection, "destructive")).toBe(true);
    expect(injection.ap).toBe(false);
  });

  it("requires proof before shared adapter MAC changes", () => {
    const managed = capabilityMatrix(true, session({ monitor: false }));
    const monitor = capabilityMatrix(true, session({ injectionProven: false }));
    const injection = capabilityMatrix(true, session({ injectionProven: true }));
    expect(sharedMacAllowed(false, managed)).toBe(true);
    expect(sharedMacAllowed(true, managed)).toBe(false);
    expect(sharedMacAllowed(true, monitor)).toBe(false);
    expect(sharedMacAllowed(true, injection)).toBe(true);
  });

  it("treats an inactive session as managed-only and labels phases", () => {
    const idle = capabilityMatrix(true, null);
    expect(idle).toEqual({ managed: true, monitor: false, injection: false, ap: false });
    expect(capabilityMatrix(false, null).managed).toBe(false);
    expect(phaseLabel("isolated")).toBe("Isolated");
    expect(phaseLabel("custom")).toBe("custom");
  });
});

describe("wifi inputs", () => {
  it("normalizes and validates MAC, BSSID, channel, count and duration", () => {
    expect(normalizeMacInput("AA:BB:CC:DD:EE:01")).toBe("aa:bb:cc:dd:ee:01");
    expect(normalizeMacInput("nope")).toBeNull();
    expect(isUnicastMac("02:00:00:00:00:01")).toBe(true);
    expect(isUnicastMac("01:00:5e:00:00:01")).toBe(false);
    expect(isUnicastMac("ff:ff:ff:ff:ff:ff")).toBe(false);
    expect(validateBssidInput("ff:ff:ff:ff:ff:ff")).toContain("unicast");
    expect(validateBssidInput("02:00:00:00:00:01")).toBe("");
    expect(validateChannelInput(6)).toBe("");
    expect(validateChannelInput(0)).not.toBe("");
    expect(validateChannelInput(234)).not.toBe("");
    expect(validateDeauthCount(32)).toBe("");
    expect(validateDeauthCount(33)).not.toBe("");
    expect(validateDeauthCount(0)).not.toBe("");
    expect(validateDurationSeconds(1)).toBe("");
    expect(validateDurationSeconds(121)).not.toBe("");
  });

  it("builds stable fingerprints and short byte labels", () => {
    expect(maskMac("00:C0:CA:B7:62:5F")).toBe("00:c0:••:••:••:5f");
    expect(maskMac("not-a-mac")).toBe("not-a-mac");
    expect(adapterFingerprint(adapter())).toBe("00:c0:ca:00:00:01@phy0@usb2/2-1/2-1:1.0");
    expect(adapterFingerprint(adapter({ permanentMac: "00:00:00:00:00:00" }))).toContain("02:00:00:00:00:01");
    expect(formatBytesShort(512)).toBe("512 B");
    expect(formatBytesShort(2048)).toBe("2.0 KiB");
    expect(formatBytesShort(3 * 1024 * 1024)).toBe("3.0 MiB");
  });
});
