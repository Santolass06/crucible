import type {
  GeomacExportView,
  GeomacImportView,
  GeomacPinInput,
  GeomacPinView,
  GeomacWlocView,
} from "./geomac-api";

const demo: { pins: GeomacPinView[]; sequence: number } = {
  pins: [
    {
      id: "demo-pin-1",
      projectId: "scratch",
      label: "Lisbon fixture AP",
      bssidMasked: "AA:BB:CC:**:**:**",
      latitude: 38.7223,
      longitude: -9.1393,
      source: "lookup",
      category: "lookup",
      accuracyM: 35,
      notes: "Synthetic browser demo pin.",
      createdAt: 1_700_000_000_000,
      updatedAt: 1_700_000_000_000,
    },
    {
      id: "demo-pin-2",
      projectId: "scratch",
      label: "Porto cracked handshake",
      bssidMasked: "10:20:30:**:**:**",
      latitude: 41.1496,
      longitude: -8.6109,
      source: "cracked_handshake",
      category: "cracked_handshake",
      accuracyM: null,
      notes: "Synthetic browser demo pin.",
      createdAt: 1_700_000_100_000,
      updatedAt: 1_700_000_100_000,
    },
  ],
  sequence: 3,
};

function mask(address: string | null | undefined): string | null {
  if (!address) return null;
  const parts = address.split(":");
  if (parts.length !== 6) return null;
  return `${parts[0]}:${parts[1]}:${parts[2]}:**:**:**`;
}

export async function geomacPins(projectId?: string): Promise<GeomacPinView[]> {
  return demo.pins.filter((pin) => !projectId || pin.projectId === projectId).map((pin) => ({ ...pin }));
}

export async function geomacAddPin(projectId: string | undefined, input: GeomacPinInput): Promise<GeomacPinView> {
  if (!Number.isFinite(input.latitude) || input.latitude < -90 || input.latitude > 90) {
    throw new Error("latitude must be between -90 and 90");
  }
  if (!Number.isFinite(input.longitude) || input.longitude < -180 || input.longitude > 180) {
    throw new Error("longitude must be between -180 and 180");
  }
  const now = Date.now();
  const pin: GeomacPinView = {
    id: `demo-pin-${demo.sequence++}`,
    projectId: projectId ?? "scratch",
    label: input.label.trim(),
    bssidMasked: mask(input.bssid),
    latitude: input.latitude,
    longitude: input.longitude,
    source: "manual",
    category: input.category ?? "manual",
    accuracyM: input.accuracyM ?? null,
    notes: input.notes?.trim() ?? "",
    createdAt: now,
    updatedAt: now,
  };
  demo.pins = [...demo.pins, pin];
  return { ...pin };
}

export async function geomacDeletePin(id: string): Promise<boolean> {
  const before = demo.pins.length;
  demo.pins = demo.pins.filter((pin) => pin.id !== id);
  return demo.pins.length !== before;
}

export async function geomacImportJson(_projectId: string | undefined, json: string): Promise<GeomacImportView> {
  let parsed: unknown;
  try {
    parsed = JSON.parse(json);
  } catch {
    throw new Error("GeoMac import is not valid JSON");
  }
  const entries = Array.isArray(parsed)
    ? parsed
    : parsed && typeof parsed === "object" && Array.isArray((parsed as { pins?: unknown }).pins)
      ? (parsed as { pins: unknown[] }).pins
      : null;
  if (!entries) throw new Error("GeoMac import must be a JSON array or object with pins");
  let imported = 0;
  for (const entry of entries) {
    if (!entry || typeof entry !== "object") throw new Error("each pin must be an object");
    const item = entry as Record<string, unknown>;
    const label = String(item.label ?? item.ssid ?? item.name ?? "").trim();
    const latitude = Number(item.latitude ?? item.lat);
    const longitude = Number(item.longitude ?? item.lng ?? item.lon);
    if (!label || !Number.isFinite(latitude) || !Number.isFinite(longitude)) {
      throw new Error("pin is missing a label or coordinates");
    }
    await geomacAddPin("scratch", {
      label,
      latitude,
      longitude,
      category: typeof item.category === "string" ? item.category.toLowerCase() : "import",
      notes: typeof item.notes === "string" ? item.notes : "",
    });
    imported += 1;
  }
  return { imported, skippedDuplicates: 0, total: imported };
}

export async function geomacExport(
  projectId: string | undefined,
  format: "kml" | "csv",
  includeAddresses: boolean,
): Promise<GeomacExportView> {
  const pins = await geomacPins(projectId);
  const content =
    format === "kml"
      ? `<?xml version="1.0" encoding="UTF-8"?>\n<kml xmlns="http://www.opengis.net/kml/2.2"><Document><name>Crucible GeoMac pins (demo)</name>${pins
          .map((pin) => `<Placemark><name>${pin.label}</name><Point><coordinates>${pin.longitude},${pin.latitude},0</coordinates></Point></Placemark>`)
          .join("")}</Document></kml>\n`
      : `label,bssid,latitude,longitude,category,source,accuracy_m,notes,created_at_utc\n${pins
          .map((pin) => `${pin.label},${includeAddresses ? (pin.bssidMasked ?? "") : (pin.bssidMasked ?? "")},${pin.latitude},${pin.longitude},${pin.category},${pin.source},,${pin.notes},`)
          .join("\n")}\n`;
  return {
    format,
    path: `/tmp/crucible-demo-geomac.${format}`,
    redacted: !includeAddresses,
    pinCount: pins.length,
    sha256: "0".repeat(64),
    bytes: content.length,
    preview: content.slice(0, 4000),
  };
}

export async function geomacWlocLookup(
  projectId: string | undefined,
  bssid: string,
  label?: string | null,
): Promise<GeomacWlocView> {
  const clean = bssid.replace(/[^0-9a-fA-F]/g, "");
  if (clean.length !== 12) throw new Error("BSSID must contain 12 hex digits");
  const pin = await geomacAddPin(projectId, {
    label: label?.trim() || `WLoc pin ${mask(clean) ?? "**:**:**:**:**:**"}`,
    bssid: clean,
    latitude: 38.7223,
    longitude: -9.1393,
    category: "lookup",
    notes: "Synthetic browser demo WLoc fixture; the real build calls Apple WLoc only on an explicit action.",
  });
  return {
    found: true,
    provider: "apple-wloc-demo",
    message: "Demo backend returned synthetic fixture coordinates.",
    pin,
  };
}
