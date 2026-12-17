import { useState } from "react";
import {
  aboutDocuments,
  appUpdateCheck,
  cvePackUpdateInstall,
  cvePackUpdatePreview,
  cvePackUpdateReset,
  dataDeleteAll,
  dataInventory,
  updateSigningKey,
  type AboutInfo,
  type AppUpdateView,
  type CvePackUpdatePreview,
  type DataInventory,
  type UpdateSigner,
} from "../../platform/api";

type SettingsLifecycleOptions = {
  onCvePackChanged: () => void;
  onDataDeleted: () => Promise<void>;
};

export type CveNotice = { kind: "installed" | "reset"; version: string };

export type CleanupNotice = { removedFiles: number; removedBytes: number; rowsCleared: number };

export type SettingsLifecycle = {
  signer: UpdateSigner | null;
  about: AboutInfo | null;
  aboutLoading: boolean;
  aboutError: string;
  inventory: DataInventory | null;
  inventoryLoading: boolean;
  inventoryError: string;
  cvePreview: CvePackUpdatePreview | null;
  cveBusy: boolean;
  cveError: string;
  cveNotice: CveNotice | null;
  appUpdate: AppUpdateView | null;
  appUpdateChecking: boolean;
  appUpdateError: string;
  cleanupBusy: boolean;
  cleanupError: string;
  cleanupNotice: CleanupNotice | null;
  open: () => Promise<void>;
  refreshInventory: () => Promise<void>;
  previewCveUpdate: (path: string) => Promise<void>;
  installCveUpdate: (path: string) => Promise<void>;
  resetCveUpdate: () => Promise<void>;
  clearCvePreview: () => void;
  checkAppUpdate: () => Promise<void>;
  deleteAllData: (confirm: string) => Promise<void>;
};

function errorText(error: unknown): string {
  return error instanceof Error ? error.message : String(error);
}

export function useSettingsLifecycle(options: SettingsLifecycleOptions): SettingsLifecycle {
  const [signer, setSigner] = useState<UpdateSigner | null>(null);
  const [about, setAbout] = useState<AboutInfo | null>(null);
  const [aboutLoading, setAboutLoading] = useState(false);
  const [aboutError, setAboutError] = useState("");
  const [inventory, setInventory] = useState<DataInventory | null>(null);
  const [inventoryLoading, setInventoryLoading] = useState(false);
  const [inventoryError, setInventoryError] = useState("");
  const [cvePreview, setCvePreview] = useState<CvePackUpdatePreview | null>(null);
  const [cveBusy, setCveBusy] = useState(false);
  const [cveError, setCveError] = useState("");
  const [cveNotice, setCveNotice] = useState<CveNotice | null>(null);
  const [appUpdate, setAppUpdate] = useState<AppUpdateView | null>(null);
  const [appUpdateChecking, setAppUpdateChecking] = useState(false);
  const [appUpdateError, setAppUpdateError] = useState("");
  const [cleanupBusy, setCleanupBusy] = useState(false);
  const [cleanupError, setCleanupError] = useState("");
  const [cleanupNotice, setCleanupNotice] = useState<CleanupNotice | null>(null);

  async function refreshInventory() {
    setInventoryLoading(true);
    setInventoryError("");
    try {
      setInventory(await dataInventory());
    } catch (error) {
      setInventoryError(errorText(error));
    } finally {
      setInventoryLoading(false);
    }
  }

  async function open() {
    setAboutLoading(true);
    setInventoryLoading(true);
    setAboutError("");
    setInventoryError("");
    const [signerResult, aboutResult, inventoryResult] = await Promise.allSettled([
      updateSigningKey(),
      aboutDocuments(),
      dataInventory(),
    ]);
    if (signerResult.status === "fulfilled") {
      setSigner(signerResult.value);
    }
    if (aboutResult.status === "fulfilled") {
      setAbout(aboutResult.value);
    } else {
      setAboutError(errorText(aboutResult.reason));
    }
    if (inventoryResult.status === "fulfilled") {
      setInventory(inventoryResult.value);
    } else {
      setInventoryError(errorText(inventoryResult.reason));
    }
    setAboutLoading(false);
    setInventoryLoading(false);
  }

  async function previewCveUpdate(path: string) {
    const trimmed = path.trim();
    setCveError("");
    setCveNotice(null);
    if (!trimmed) {
      setCvePreview(null);
      setCveError("Enter the absolute path of a signed CVE pack update file.");
      return;
    }
    setCveBusy(true);
    try {
      setCvePreview(await cvePackUpdatePreview(trimmed));
    } catch (error) {
      setCvePreview(null);
      setCveError(errorText(error));
    } finally {
      setCveBusy(false);
    }
  }

  async function installCveUpdate(path: string) {
    const trimmed = path.trim();
    setCveError("");
    setCveNotice(null);
    setCveBusy(true);
    try {
      const view = await cvePackUpdateInstall(trimmed, true);
      setCvePreview(null);
      setCveNotice({ kind: "installed", version: view.packVersion });
      options.onCvePackChanged();
      void refreshInventory();
    } catch (error) {
      setCveError(errorText(error));
    } finally {
      setCveBusy(false);
    }
  }

  async function resetCveUpdate() {
    setCveError("");
    setCveNotice(null);
    setCveBusy(true);
    try {
      const view = await cvePackUpdateReset();
      setCvePreview(null);
      setCveNotice({ kind: "reset", version: view.packVersion });
      options.onCvePackChanged();
      void refreshInventory();
    } catch (error) {
      setCveError(errorText(error));
    } finally {
      setCveBusy(false);
    }
  }

  function clearCvePreview() {
    setCvePreview(null);
    setCveError("");
  }

  async function checkAppUpdate() {
    setAppUpdateChecking(true);
    setAppUpdateError("");
    try {
      setAppUpdate(await appUpdateCheck());
    } catch (error) {
      setAppUpdateError(errorText(error));
    } finally {
      setAppUpdateChecking(false);
    }
  }

  async function deleteAllData(confirm: string) {
    setCleanupBusy(true);
    setCleanupError("");
    setCleanupNotice(null);
    try {
      const report = await dataDeleteAll(confirm);
      setInventory(null);
      setCvePreview(null);
      setCveNotice(null);
      setCleanupNotice({
        removedFiles: report.removedFiles,
        removedBytes: report.removedBytes,
        rowsCleared: report.rowsCleared,
      });
      await options.onDataDeleted();
    } catch (error) {
      setCleanupError(errorText(error));
    } finally {
      setCleanupBusy(false);
    }
  }

  return {
    signer,
    about,
    aboutLoading,
    aboutError,
    inventory,
    inventoryLoading,
    inventoryError,
    cvePreview,
    cveBusy,
    cveError,
    cveNotice,
    appUpdate,
    appUpdateChecking,
    appUpdateError,
    cleanupBusy,
    cleanupError,
    cleanupNotice,
    open,
    refreshInventory,
    previewCveUpdate,
    installCveUpdate,
    resetCveUpdate,
    clearCvePreview,
    checkAppUpdate,
    deleteAllData,
  };
}
