import { invoke, isTauri } from "@tauri-apps/api/core";

export type GeomacPinView = {
  id: string;
  projectId: string;
  label: string;
  bssidMasked: string | null;
  latitude: number;
  longitude: number;
  source: string;
  category: string;
  accuracyM: number | null;
  notes: string;
  createdAt: number;
  updatedAt: number;
};

export type GeomacPinInput = {
  label: string;
  bssid?: string | null;
  latitude: number;
  longitude: number;
  category?: string | null;
  notes?: string | null;
  accuracyM?: number | null;
};

export type GeomacImportView = {
  imported: number;
  skippedDuplicates: number;
  total: number;
};

export type GeomacExportView = {
  format: string;
  path: string;
  redacted: boolean;
  pinCount: number;
  sha256: string;
  bytes: number;
  preview: string;
};

export type GeomacWlocView = {
  found: boolean;
  provider: string;
  message: string;
  pin: GeomacPinView | null;
};

export async function geomacPins(projectId?: string, limit = 1000): Promise<GeomacPinView[]> {
  if (!isTauri()) return (await import("./geomac-demo")).geomacPins(projectId);
  return invoke<GeomacPinView[]>("geomac_pins", { projectId: projectId ?? null, limit });
}

export async function geomacAddPin(projectId: string | undefined, input: GeomacPinInput): Promise<GeomacPinView> {
  if (!isTauri()) return (await import("./geomac-demo")).geomacAddPin(projectId, input);
  return invoke<GeomacPinView>("geomac_add_pin", { projectId: projectId ?? null, input });
}

export async function geomacDeletePin(id: string): Promise<boolean> {
  if (!isTauri()) return (await import("./geomac-demo")).geomacDeletePin(id);
  return invoke<boolean>("geomac_delete_pin", { id });
}

export async function geomacImportJson(projectId: string | undefined, json: string): Promise<GeomacImportView> {
  if (!isTauri()) return (await import("./geomac-demo")).geomacImportJson(projectId, json);
  return invoke<GeomacImportView>("geomac_import_json", { projectId: projectId ?? null, json });
}

export async function geomacExport(
  projectId: string | undefined,
  format: "kml" | "csv",
  includeAddresses = false,
): Promise<GeomacExportView> {
  if (!isTauri()) return (await import("./geomac-demo")).geomacExport(projectId, format, includeAddresses);
  return invoke<GeomacExportView>("geomac_export", {
    projectId: projectId ?? null,
    format,
    includeAddresses,
  });
}

export async function geomacWlocLookup(
  projectId: string | undefined,
  bssid: string,
  label?: string | null,
): Promise<GeomacWlocView> {
  if (!isTauri()) return (await import("./geomac-demo")).geomacWlocLookup(projectId, bssid, label);
  return invoke<GeomacWlocView>("geomac_wloc_lookup", {
    projectId: projectId ?? null,
    bssid,
    label: label ?? null,
  });
}
