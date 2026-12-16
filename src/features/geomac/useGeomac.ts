import { useState } from "react";
import {
  geomacAddPin,
  geomacDeletePin,
  geomacExport,
  geomacImportJson,
  geomacPins,
  geomacWlocLookup,
  type GeomacExportView,
  type GeomacImportView,
  type GeomacPinInput,
  type GeomacPinView,
  type GeomacWlocView,
} from "../../platform/geomac-api";

function describeError(error: unknown): string {
  return error instanceof Error ? error.message : String(error);
}

export type GeomacController = {
  pins: GeomacPinView[];
  loading: boolean;
  busy: boolean;
  error: string;
  notice: string;
  exportResult: GeomacExportView | null;
  importResult: GeomacImportView | null;
  wlocResult: GeomacWlocView | null;
  open: (projectId?: string) => Promise<void>;
  refresh: (projectId?: string) => Promise<void>;
  addPin: (projectId: string | undefined, input: GeomacPinInput) => Promise<boolean>;
  deletePin: (projectId: string | undefined, id: string) => Promise<void>;
  importJson: (projectId: string | undefined, json: string) => Promise<void>;
  exportPins: (
    projectId: string | undefined,
    format: "kml" | "csv",
    includeAddresses: boolean,
  ) => Promise<void>;
  wlocLookup: (projectId: string | undefined, bssid: string, label?: string | null) => Promise<void>;
  clearExport: () => void;
  clearMessages: () => void;
};

export function useGeomac(): GeomacController {
  const [pins, setPins] = useState<GeomacPinView[]>([]);
  const [loading, setLoading] = useState(false);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const [notice, setNotice] = useState("");
  const [exportResult, setExportResult] = useState<GeomacExportView | null>(null);
  const [importResult, setImportResult] = useState<GeomacImportView | null>(null);
  const [wlocResult, setWlocResult] = useState<GeomacWlocView | null>(null);

  async function loadPins(projectId?: string) {
    const next = await geomacPins(projectId, 5000);
    setPins(next);
  }

  async function open(projectId?: string) {
    setLoading(true);
    setError("");
    setNotice("");
    setExportResult(null);
    setImportResult(null);
    setWlocResult(null);
    try {
      await loadPins(projectId);
    } catch (caught) {
      setError(`GeoMac load failed. ${describeError(caught)}`);
    } finally {
      setLoading(false);
    }
  }

  async function refresh(projectId?: string) {
    try {
      await loadPins(projectId);
    } catch (caught) {
      setError(`GeoMac refresh failed. ${describeError(caught)}`);
    }
  }

  async function run<T>(
    label: string,
    action: () => Promise<T>,
    projectId: string | undefined,
    success?: (value: T) => void,
  ): Promise<T | null> {
    setBusy(true);
    setError("");
    try {
      const value = await action();
      success?.(value);
      try {
        await loadPins(projectId);
      } catch {
        setNotice("Pin was saved, but the pin list refresh failed; press Refresh.");
      }
      return value;
    } catch (caught) {
      setError(`${label} failed. ${describeError(caught)}`);
      return null;
    } finally {
      setBusy(false);
    }
  }

  async function addPin(projectId: string | undefined, input: GeomacPinInput): Promise<boolean> {
    const result = await run("Add pin", () => geomacAddPin(projectId, input), projectId, (pin) => {
      setNotice(`Pin “${pin.label}” added.`);
    });
    return result !== null;
  }

  async function deletePin(projectId: string | undefined, id: string) {
    await run("Delete pin", () => geomacDeletePin(id), projectId, (removed) => {
      setNotice(removed ? "Pin deleted." : "Pin was already removed.");
    });
  }

  async function importJson(projectId: string | undefined, json: string) {
    await run("Import pins", () => geomacImportJson(projectId, json), projectId, (result) => {
      setImportResult(result);
      setNotice(
        `Imported ${result.imported} pin(s); skipped ${result.skippedDuplicates} duplicate(s).`,
      );
    });
  }

  async function exportPins(
    projectId: string | undefined,
    format: "kml" | "csv",
    includeAddresses: boolean,
  ) {
    setBusy(true);
    setError("");
    try {
      const result = await geomacExport(projectId, format, includeAddresses);
      setExportResult(result);
      setNotice(
        `${format.toUpperCase()} export written to ${result.path} (${result.pinCount} pin(s), ${result.redacted ? "addresses masked" : "full addresses included"}).`,
      );
    } catch (caught) {
      setError(`GeoMac export failed. ${describeError(caught)}`);
    } finally {
      setBusy(false);
    }
  }

  async function wlocLookup(projectId: string | undefined, bssid: string, label?: string | null) {
    await run("Apple WLoc lookup", () => geomacWlocLookup(projectId, bssid, label), projectId, (result) => {
      setWlocResult(result);
      setNotice(result.found ? "WLoc lookup returned coordinates." : result.message);
    });
  }

  return {
    pins,
    loading,
    busy,
    error,
    notice,
    exportResult,
    importResult,
    wlocResult,
    open,
    refresh,
    addPin,
    deletePin,
    importJson,
    exportPins,
    wlocLookup,
    clearExport: () => setExportResult(null),
    clearMessages: () => {
      setError("");
      setNotice("");
    },
  };
}
