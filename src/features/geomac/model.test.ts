import { describe, expect, it } from "vitest";
import type { GeomacPinView } from "../../platform/geomac-api";
import {
  filterGeomacPins,
  formatCoordinates,
  normalizeBssidInput,
  pinSearchSummary,
  projectToMap,
  validatePinForm,
  validateWlocInput,
  WORLD_HEIGHT,
  WORLD_WIDTH,
} from "./model";

function pin(overrides: Partial<GeomacPinView> = {}): GeomacPinView {
  return {
    id: "pin-1",
    projectId: "scratch",
    label: "Office AP",
    bssidMasked: "AA:BB:CC:**:**:**",
    latitude: 38.7223,
    longitude: -9.1393,
    source: "lookup",
    category: "lookup",
    accuracyM: 35,
    notes: "fixture",
    createdAt: 0,
    updatedAt: 0,
    ...overrides,
  };
}

describe("GeoMac model helpers", () => {
  it("filters by query, category and cracked-only", () => {
    const pins = [
      pin(),
      pin({ id: "pin-2", label: "Cracked AP", category: "cracked_handshake", source: "cracked_handshake", notes: "lab" }),
      pin({ id: "pin-3", label: "Manual pin", category: "manual", source: "manual", bssidMasked: null }),
    ];
    expect(filterGeomacPins(pins, { query: "", category: "", crackedOnly: false })).toHaveLength(3);
    expect(filterGeomacPins(pins, { query: "office", category: "", crackedOnly: false })).toHaveLength(1);
    expect(filterGeomacPins(pins, { query: "", category: "lookup", crackedOnly: false })).toHaveLength(1);
    expect(filterGeomacPins(pins, { query: "", category: "", crackedOnly: true })).toHaveLength(1);
    expect(filterGeomacPins(pins, { query: "lab", category: "", crackedOnly: true })[0].id).toBe("pin-2");
    expect(filterGeomacPins(pins, { query: "aa:bb:cc", category: "", crackedOnly: false })).toHaveLength(2);
    expect(pinSearchSummary(pins)).toBe("3 pin(s): 1 lookup, 1 cracked, 1 other");
  });

  it("projects coordinates onto the equirectangular map", () => {
    expect(projectToMap(0, 0)).toEqual({ x: WORLD_WIDTH / 2, y: WORLD_HEIGHT / 2 });
    expect(projectToMap(90, -180)).toEqual({ x: 0, y: 0 });
    expect(projectToMap(-90, 180)).toEqual({ x: WORLD_WIDTH, y: WORLD_HEIGHT });
    const clamped = projectToMap(120, 200);
    expect(clamped.x).toBeGreaterThanOrEqual(0);
    expect(clamped.x).toBeLessThanOrEqual(WORLD_WIDTH);
    expect(clamped.y).toBeGreaterThanOrEqual(0);
    expect(clamped.y).toBeLessThanOrEqual(WORLD_HEIGHT);
    expect(formatCoordinates(38.7223, -9.1393)).toBe("38.7223° N, 9.1393° W");
    expect(formatCoordinates(-33.8688, 151.2093)).toBe("33.8688° S, 151.2093° E");
  });

  it("normalizes BSSIDs and validates WLoc input", () => {
    expect(normalizeBssidInput("")).toBeNull();
    expect(normalizeBssidInput("aa-bb-cc-dd-ee-ff")).toBe("AA:BB:CC:DD:EE:FF");
    expect(normalizeBssidInput("aabbccddeeff")).toBe("AA:BB:CC:DD:EE:FF");
    expect(typeof normalizeBssidInput("aabbcc")).toBe("string");
    expect(validateWlocInput("")).toContain("Enter a BSSID");
    expect(validateWlocInput("aabbcc")).toContain("12 hex");
    expect(validateWlocInput("AA:BB:CC:DD:EE:FF")).toBeNull();
  });

  it("validates manual pin forms and returns typed values", () => {
    const valid = validatePinForm({
      label: "  Office AP  ",
      bssid: "aa:bb:cc:dd:ee:ff",
      latitude: "38.7223",
      longitude: "-9.1393",
      category: "lookup",
      accuracy: "35",
      notes: " fixture ",
    });
    expect(valid.error).toBeUndefined();
    expect(valid.pin).toEqual({
      label: "Office AP",
      bssid: "AA:BB:CC:DD:EE:FF",
      latitude: 38.7223,
      longitude: -9.1393,
      category: "lookup",
      accuracyM: 35,
      notes: "fixture",
    });

    const optional = validatePinForm({
      label: "No BSSID",
      bssid: "",
      latitude: "0",
      longitude: "0",
      category: "manual",
      accuracy: "",
      notes: "",
    });
    expect(optional.pin?.bssid).toBeNull();
    expect(optional.pin?.accuracyM).toBeNull();

    expect(validatePinForm({ label: "", bssid: "", latitude: "1", longitude: "2", category: "manual", accuracy: "", notes: "" }).error).toContain("Label");
    expect(validatePinForm({ label: "x", bssid: "", latitude: "91", longitude: "2", category: "manual", accuracy: "", notes: "" }).error).toContain("Latitude");
    expect(validatePinForm({ label: "x", bssid: "", latitude: "1", longitude: "-181", category: "manual", accuracy: "", notes: "" }).error).toContain("Longitude");
    expect(validatePinForm({ label: "x", bssid: "bad", latitude: "1", longitude: "2", category: "manual", accuracy: "", notes: "" }).error).toContain("BSSID");
    expect(validatePinForm({ label: "x", bssid: "", latitude: "1", longitude: "2", category: "manual", accuracy: "1.5", notes: "" }).error).toContain("Accuracy");
    expect(validatePinForm({ label: "x", bssid: "", latitude: "1", longitude: "2", category: "import", accuracy: "", notes: "" }).error).toContain("category");
    expect(validatePinForm({ label: "x", bssid: "", latitude: "1", longitude: "2", category: "manual", accuracy: "", notes: "n".repeat(501) }).error).toContain("Notes");
  });
});
