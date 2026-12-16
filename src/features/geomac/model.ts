import type { Tone } from "../../components/Badge";
import type { GeomacPinView } from "../../platform/geomac-api";

export const GEOMAC_CATEGORIES = [
  { id: "lookup", label: "WLoc lookup", tone: "info" as Tone },
  { id: "scan", label: "Wi-Fi scan", tone: "accent" as Tone },
  { id: "cracked_handshake", label: "Cracked handshake", tone: "warn" as Tone },
  { id: "cracked_pixie", label: "Cracked Pixie", tone: "warn" as Tone },
  { id: "manual", label: "Manual", tone: "neutral" as Tone },
  { id: "import", label: "Imported", tone: "neutral" as Tone },
];

export const WORLD_WIDTH = 720;
export const WORLD_HEIGHT = 360;

export type PinFilters = {
  query: string;
  category: string;
  crackedOnly: boolean;
};

export function categoryLabel(category: string): string {
  return GEOMAC_CATEGORIES.find((item) => item.id === category)?.label ?? category;
}

export function categoryTone(category: string): Tone {
  return GEOMAC_CATEGORIES.find((item) => item.id === category)?.tone ?? "neutral";
}

export function maskBssid(address: string | null): string {
  if (!address) return "No BSSID";
  const parts = address.split(":");
  if (parts.length !== 6) return "**:**:**:**:**:**";
  return `${parts[0]}:${parts[1]}:${parts[2]}:**:**:**`;
}

export function filterGeomacPins(pins: GeomacPinView[], filters: PinFilters): GeomacPinView[] {
  const query = filters.query.trim().toLowerCase();
  return pins.filter((pin) => {
    if (filters.category && pin.category !== filters.category) return false;
    if (filters.crackedOnly && !pin.category.startsWith("cracked_")) return false;
    if (!query) return true;
    return [pin.label, pin.notes, pin.category, pin.source, pin.bssidMasked ?? ""]
      .join(" ")
      .toLowerCase()
      .includes(query);
  });
}

export function projectToMap(latitude: number, longitude: number): { x: number; y: number } {
  const clampedLat = Math.max(-90, Math.min(90, latitude));
  let wrappedLon = longitude % 360;
  if (wrappedLon > 180) wrappedLon -= 360;
  if (wrappedLon < -180) wrappedLon += 360;
  return {
    x: ((wrappedLon + 180) / 360) * WORLD_WIDTH,
    y: ((90 - clampedLat) / 180) * WORLD_HEIGHT,
  };
}

export function formatCoordinates(latitude: number, longitude: number): string {
  const latHemisphere = latitude >= 0 ? "N" : "S";
  const lonHemisphere = longitude >= 0 ? "E" : "W";
  return `${Math.abs(latitude).toFixed(4)}° ${latHemisphere}, ${Math.abs(longitude).toFixed(4)}° ${lonHemisphere}`;
}

export type PinFormValues = {
  label: string;
  bssid: string;
  latitude: string;
  longitude: string;
  category: string;
  accuracy: string;
  notes: string;
};

export type ValidatedPinForm = {
  label: string;
  bssid: string | null;
  latitude: number;
  longitude: number;
  category: string;
  accuracyM: number | null;
  notes: string;
};

export function normalizeBssidInput(value: string): string | null | string {
  const raw = value.trim();
  if (!raw) return null;
  const hex = raw.replace(/[\s:-]/g, "");
  if (!/^[0-9a-fA-F]{12}$/.test(hex)) {
    return "BSSID must contain exactly 12 hex digits (colon-separated or plain).";
  }
  const upper = hex.toUpperCase();
  return [0, 2, 4, 6, 8, 10].map((index) => upper.slice(index, index + 2)).join(":");
}

export function validatePinForm(values: PinFormValues): { pin?: ValidatedPinForm; error?: string } {
  const label = values.label.trim();
  if (!label) return { error: "Label is required." };
  if (label.length > 120) return { error: "Label must be 120 characters or fewer." };
  const latitude = Number(values.latitude);
  if (!values.latitude.trim() || !Number.isFinite(latitude) || latitude < -90 || latitude > 90) {
    return { error: "Latitude must be a finite number between -90 and 90." };
  }
  const longitude = Number(values.longitude);
  if (!values.longitude.trim() || !Number.isFinite(longitude) || longitude < -180 || longitude > 180) {
    return { error: "Longitude must be a finite number between -180 and 180." };
  }
  const bssid = normalizeBssidInput(values.bssid);
  if (bssid !== null && typeof bssid === "string" && bssid.includes(" ")) {
    return { error: bssid };
  }
  const category = values.category || "manual";
  if (!GEOMAC_CATEGORIES.some((item) => item.id === category) || category === "import") {
    return { error: "Choose a valid pin category." };
  }
  let accuracyM: number | null = null;
  if (values.accuracy.trim()) {
    const parsed = Number(values.accuracy);
    if (!Number.isInteger(parsed) || parsed < 0 || parsed > 100000) {
      return { error: "Accuracy must be a whole number of metres between 0 and 100000." };
    }
    accuracyM = parsed;
  }
  const notes = values.notes.trim();
  if (notes.length > 500) return { error: "Notes must be 500 characters or fewer." };
  return {
    pin: {
      label,
      bssid: typeof bssid === "string" ? bssid : null,
      latitude,
      longitude,
      category,
      accuracyM,
      notes,
    },
  };
}

export function validateWlocInput(bssid: string): string | null {
  const normalized = normalizeBssidInput(bssid);
  if (normalized === null) return "Enter a BSSID (12 hex digits) before calling Apple WLoc.";
  if (typeof normalized === "string" && normalized.includes(" ")) return normalized;
  return null;
}

export function formatBytesShort(bytes: number): string {
  if (bytes < 1024) return `${bytes} B`;
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KB`;
  return `${(bytes / (1024 * 1024)).toFixed(1)} MB`;
}

export function pinSearchSummary(pins: GeomacPinView[]): string {
  const lookup = pins.filter((pin) => pin.category === "lookup").length;
  const cracked = pins.filter((pin) => pin.category.startsWith("cracked_")).length;
  const manual = pins.length - lookup - cracked;
  return `${pins.length} pin(s): ${lookup} lookup, ${cracked} cracked, ${manual} other`;
}
