import { act, renderHook, waitFor } from "@testing-library/react";
import { beforeEach, describe, expect, it, vi } from "vitest";
import * as api from "../../platform/api";
import { useSettingsLifecycle } from "./useSettingsLifecycle";

vi.mock("../../platform/api", () => ({
  updateSigningKey: vi.fn(),
  aboutDocuments: vi.fn(),
  dataInventory: vi.fn(),
  cvePackUpdatePreview: vi.fn(),
  cvePackUpdateInstall: vi.fn(),
  cvePackUpdateReset: vi.fn(),
  appUpdateCheck: vi.fn(),
  dataDeleteAll: vi.fn(),
}));

const lifecycleInventory: api.DataInventory = {
  configDir: "~/.config/crucible",
  dataDir: "~/.local/share/crucible",
  stateDir: "~/.local/state/crucible",
  totalBytes: 0,
  totalFiles: 0,
  categories: [],
  counts: {
    projects: 1,
    jobs: 0,
    audits: 0,
    cveRuns: 0,
    arsenalRuns: 0,
    wifiHandshakes: 0,
    wordlists: 0,
    crackRuns: 0,
    msfModules: 0,
    msfPayloads: 0,
    msfLabSessions: 0,
    labSessions: 0,
    labPackages: 0,
    bleDevices: 0,
    bleHfpRecordings: 0,
    geomacPins: 0,
    cvePackUpdates: 0,
  },
};

const lifecycleAbout: api.AboutInfo = {
  name: "Crucible",
  version: "0.1.0",
  license: "GPL-3.0-only",
  upstreamProject: "StrykerOSS",
  upstreamUrl: "https://github.com/zalexdev/strykerapp",
  upstreamCommit: "7590566",
  upstreamLicense: "GNU General Public License v3.0",
  documents: [],
};

const lifecyclePreview: api.CvePackUpdatePreview = {
  path: "/tmp/update.json",
  envelopeSha256: "e".repeat(64),
  packSha256: "c".repeat(64),
  packVersion: "2026.12.2",
  currentPackVersion: "2026.12.1",
  minAppVersion: "0.1.0",
  publishedAt: "2026-12-17",
  sourcesFetchedAt: "2026-12-17",
  entriesSha256: "d".repeat(64),
  entryCount: 12,
  variantCount: 13,
  newer: true,
  signerFingerprint: "bd26765bad87c30b",
  payloadBytes: 100,
};

const packedView: api.CvePackView = {
  schema: "crucible.cve-pack/v1",
  packVersion: "2026.12.2",
  publishedAt: "2026-12-17",
  sourcesFetchedAt: "2026-12-17",
  license: "GPL-3.0-or-later",
  entriesSha256: "d".repeat(64),
  mode: "safe",
  source: "installed",
  packSha256: "c".repeat(64),
  signerFingerprint: "bd26765bad87c30b",
  installedAt: 100,
  entries: [],
};

const appUpdate: api.AppUpdateView = {
  currentVersion: "0.1.0",
  latestVersion: "0.1.0",
  newer: false,
  publishedAt: "2026-12-17",
  notes: "notes",
  assets: [],
  signerFingerprint: "bd26765bad87c30b",
  manifestSha256: "a".repeat(64),
  checkedAt: 100,
};

const signer: api.UpdateSigner = {
  publicKey: "ab".repeat(32),
  fingerprint: "bd26765bad87c30b",
};

describe("useSettingsLifecycle", () => {
  beforeEach(() => {
    vi.clearAllMocks();
    vi.mocked(api.updateSigningKey).mockResolvedValue(signer);
    vi.mocked(api.aboutDocuments).mockResolvedValue(lifecycleAbout);
    vi.mocked(api.dataInventory).mockResolvedValue(lifecycleInventory);
    vi.mocked(api.cvePackUpdatePreview).mockResolvedValue(lifecyclePreview);
    vi.mocked(api.cvePackUpdateInstall).mockResolvedValue(packedView);
    vi.mocked(api.cvePackUpdateReset).mockResolvedValue({
      ...packedView,
      packVersion: "2026.12.1",
      source: "bundled",
      signerFingerprint: null,
      installedAt: null,
    });
    vi.mocked(api.appUpdateCheck).mockResolvedValue(appUpdate);
    vi.mocked(api.dataDeleteAll).mockResolvedValue({
      removedFiles: 4,
      removedBytes: 2048,
      rowsCleared: 3,
      settingsReset: true,
      completedAt: 100,
    });
  });

  it("loads signer, about documents and inventory when opened", async () => {
    const { result } = renderHook(() =>
      useSettingsLifecycle({
        onCvePackChanged: vi.fn(),
        onDataDeleted: vi.fn(async () => undefined),
      }),
    );
    await act(async () => {
      await result.current.open();
    });
    await waitFor(() => {
      expect(result.current.signer?.fingerprint).toBe("bd26765bad87c30b");
      expect(result.current.about?.upstreamCommit).toBe("7590566");
      expect(result.current.inventory?.totalFiles).toBe(0);
    });
    expect(result.current.aboutLoading).toBe(false);
    expect(result.current.inventoryLoading).toBe(false);
  });

  it("previews, installs with confirmation, resets and refreshes the pack callback", async () => {
    const onCvePackChanged = vi.fn();
    const onDataDeleted = vi.fn(async () => undefined);
    const { result } = renderHook(() =>
      useSettingsLifecycle({ onCvePackChanged, onDataDeleted }),
    );
    await act(async () => {
      await result.current.previewCveUpdate(" /tmp/update.json ");
    });
    expect(api.cvePackUpdatePreview).toHaveBeenCalledWith("/tmp/update.json");
    expect(result.current.cvePreview?.packVersion).toBe("2026.12.2");

    await act(async () => {
      await result.current.installCveUpdate(" /tmp/update.json ");
    });
    expect(api.cvePackUpdateInstall).toHaveBeenCalledWith("/tmp/update.json", true);
    expect(onCvePackChanged).toHaveBeenCalledTimes(1);
    expect(result.current.cvePreview).toBeNull();
    expect(result.current.cveNotice).toEqual({ kind: "installed", version: "2026.12.2" });

    await act(async () => {
      await result.current.resetCveUpdate();
    });
    expect(api.cvePackUpdateReset).toHaveBeenCalled();
    expect(onCvePackChanged).toHaveBeenCalledTimes(2);
    expect(result.current.cveNotice).toEqual({ kind: "reset", version: "2026.12.1" });
  });

  it("surfaces preview, install, app update and cleanup errors without success state", async () => {
    vi.mocked(api.cvePackUpdatePreview).mockRejectedValueOnce(new Error("bad signature"));
    vi.mocked(api.cvePackUpdateInstall).mockRejectedValueOnce(new Error("old app"));
    vi.mocked(api.appUpdateCheck).mockRejectedValueOnce(new Error("network down"));
    vi.mocked(api.dataDeleteAll).mockRejectedValueOnce(new Error("active jobs"));
    const onCvePackChanged = vi.fn();
    const onDataDeleted = vi.fn(async () => undefined);
    const { result } = renderHook(() =>
      useSettingsLifecycle({ onCvePackChanged, onDataDeleted }),
    );
    await act(async () => {
      await result.current.previewCveUpdate("/tmp/bad.json");
    });
    expect(result.current.cveError).toBe("bad signature");
    expect(result.current.cvePreview).toBeNull();

    await act(async () => {
      await result.current.installCveUpdate("/tmp/bad.json");
    });
    expect(result.current.cveError).toBe("old app");
    expect(onCvePackChanged).not.toHaveBeenCalled();

    await act(async () => {
      await result.current.previewCveUpdate("   ");
    });
    expect(result.current.cveError).toMatch(/absolute path/i);

    await act(async () => {
      await result.current.checkAppUpdate();
    });
    expect(result.current.appUpdateError).toBe("network down");
    expect(result.current.appUpdate).toBeNull();

    await act(async () => {
      await result.current.deleteAllData("DELETE");
    });
    expect(result.current.cleanupError).toBe("active jobs");
    expect(result.current.cleanupNotice).toBeNull();
    expect(onDataDeleted).not.toHaveBeenCalled();
  });

  it("reports cleanup success and awaits the reset callback", async () => {
    const onDataDeleted = vi.fn(async () => undefined);
    const { result } = renderHook(() =>
      useSettingsLifecycle({ onCvePackChanged: vi.fn(), onDataDeleted }),
    );
    await act(async () => {
      await result.current.deleteAllData("DELETE");
    });
    expect(api.dataDeleteAll).toHaveBeenCalledWith("DELETE");
    expect(result.current.cleanupNotice).toEqual({
      removedFiles: 4,
      removedBytes: 2048,
      rowsCleared: 3,
    });
    expect(onDataDeleted).toHaveBeenCalledTimes(1);
    expect(result.current.inventory).toBeNull();
  });

  it("stores a successful app update check", async () => {
    const { result } = renderHook(() =>
      useSettingsLifecycle({
        onCvePackChanged: vi.fn(),
        onDataDeleted: vi.fn(async () => undefined),
      }),
    );
    await act(async () => {
      await result.current.checkAppUpdate();
    });
    expect(result.current.appUpdate?.latestVersion).toBe("0.1.0");
    expect(result.current.appUpdateError).toBe("");
  });
});
