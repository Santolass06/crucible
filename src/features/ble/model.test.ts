import { describe, expect, it } from "vitest";
import type { BleDeviceView, FastPairPayload } from "../../platform/ble-api";
import {
  canRunKind,
  fastPairSummary,
  filterBleDevices,
  formatHexBytes,
  formatRssi,
  labRemainingSeconds,
  maskMac,
  pairingModeLabel,
  pairingModeTone,
  parseModelIdInput,
  requiredModeLabel,
  sortDevicesByRssi,
  validateFilterInput,
  verdictLabel,
  verdictTone,
} from "./model";

function device(overrides: Partial<BleDeviceView> = {}): BleDeviceView {
  return {
    address: "AA:BB:CC:DD:EE:FF",
    addressType: "random",
    name: "Demo Buds",
    modelId: 1917389,
    modelIdHex: "0x1D41CD",
    modelName: "JBL Clip 5",
    modelKnown: true,
    modelHasPublicKey: true,
    firstSeen: 1,
    lastSeen: 2,
    rssi: -50,
    txPower: -4,
    connectable: true,
    scannable: false,
    fastPair: { kind: "discoverable", modelId: 1917389 },
    uuids: [],
    serviceData: {},
    manufacturerData: {},
    rawHex: "",
    ...overrides,
  };
}

describe("BLE model helpers", () => {
  it("gates passive, probe and lab chain by Safety Mode", () => {
    expect(canRunKind("passive", "safe")).toBe(true);
    expect(canRunKind("probe", "safe")).toBe(false);
    expect(canRunKind("probe", "intrusive")).toBe(true);
    expect(canRunKind("lab_chain", "intrusive")).toBe(false);
    expect(canRunKind("lab_chain", "destructive")).toBe(true);
    expect(requiredModeLabel("passive")).toBe("Safe");
    expect(requiredModeLabel("probe")).toBe("Intrusive");
    expect(requiredModeLabel("lab_chain")).toBe("Destructive");
  });

  it("masks addresses, formats rssi and labels verdicts", () => {
    expect(maskMac("AA:BB:CC:DD:EE:FF")).toBe("AA:BB:CC:**:**:**");
    expect(maskMac("bad")).toBe("**:**:**:**:**:**");
    expect(formatRssi(-42)).toBe("-42 dBm");
    expect(formatRssi(null)).toBe("—");
    expect(formatHexBytes([0, 15, 255])).toBe("00 0F FF");
    expect(verdictLabel("vulnerable")).toBe("Vulnerable");
    expect(verdictLabel("write_ack_only")).toBe("write_ack_only");
    expect(verdictTone("patched")).toBe("safe");
    expect(verdictTone("vulnerable")).toBe("danger");
    expect(verdictTone("inconclusive")).toBe("warn");
    expect(verdictTone("completed")).toBe("lab");
    expect(labRemainingSeconds(1_000, 400)).toBe(1);
    expect(labRemainingSeconds(1_000, 2_000)).toBe(0);
  });

  it("summarizes Fast Pair payload variants and pairing-mode labels", () => {
    const discoverable: FastPairPayload = { kind: "discoverable", modelId: 0xf00000 };
    expect(fastPairSummary(discoverable)).toContain("Pairing mode");
    expect(fastPairSummary(discoverable)).toContain("0xF00000");
    expect(pairingModeLabel({ fastPair: discoverable })).toBe("Pairing mode");
    expect(pairingModeTone({ fastPair: discoverable })).toBe("warn");

    const account: FastPairPayload = {
      kind: "versioned",
      versionFlags: 0,
      accountFilter: { hideUi: false, bytes: [2, 12, 128, 42] },
      salt: [0xc7, 0xc8],
      battery: {
        rawHex: "404040",
        leftPercent: 64,
        leftCharging: false,
        rightPercent: 64,
        rightCharging: false,
        casePercent: 64,
        caseCharging: false,
      },
      modelId: null,
      capabilityMap: null,
      coordinatedSetHex: null,
      unknownFields: [],
    };
    const summary = fastPairSummary(account);
    expect(summary).toContain("account filter (4 B)");
    expect(summary).toContain("salt c7c8");
    expect(summary).toContain("battery L 64%");
    expect(pairingModeLabel({ fastPair: account })).toBe("Account data");
    expect(pairingModeTone({ fastPair: account })).toBe("info");

    const malformed: FastPairPayload = { kind: "malformed", reason: "truncated TLV", rawHex: "00" };
    expect(fastPairSummary(malformed)).toContain("Unknown Fast Pair format");
    expect(pairingModeLabel({ fastPair: malformed })).toBe("Unknown Fast Pair format");
    expect(fastPairSummary(null)).toBe("No Fast Pair service data");
  });

  it("filters devices by name, address, model and pairing label and sorts by RSSI", () => {
    const devices = [
      device(),
      device({ address: "11:22:33:44:55:66", name: "Speaker", modelName: "Sonos Ace", rssi: -30, fastPair: null }),
    ];
    expect(filterBleDevices(devices, "jbl")).toHaveLength(1);
    expect(filterBleDevices(devices, "44:55")).toHaveLength(1);
    expect(filterBleDevices(devices, "pairing mode")).toHaveLength(1);
    expect(filterBleDevices(devices, "   ")).toHaveLength(2);
    expect(sortDevicesByRssi(devices)[0].name).toBe("Speaker");
  });

  it("parses model IDs and validates filter fields", () => {
    expect(parseModelIdInput("0x1D41CD")).toBe(1917389);
    expect(parseModelIdInput("1917389")).toBe(1917389);
    expect(parseModelIdInput("F00000")).toBe(0xf00000);
    expect(parseModelIdInput("0xFFFFFF")).toBe(0xffffff);
    expect(parseModelIdInput("0x1000000")).toBeNull();
    expect(parseModelIdInput("not a model")).toBeNull();
    expect(parseModelIdInput("")).toBeNull();

    expect(validateFilterInput("11223344556677889900aabbccddeeff", "c7c8", "020c802a")).toBeNull();
    expect(validateFilterInput("1122", "c7c8", "020c802a")).toContain("Account key");
    expect(validateFilterInput("11223344556677889900aabbccddeeff", "c7", "020c802a")).toContain("Salt");
    expect(validateFilterInput("11223344556677889900aabbccddeeff", "c7c8", "0g")).toContain("filter");
    expect(validateFilterInput("11223344556677889900aabbccddeeff", "c7c8", "")).toContain("filter");
  });
});
