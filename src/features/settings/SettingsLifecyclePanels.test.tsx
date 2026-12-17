import { fireEvent, render, screen } from "@testing-library/react";
import { describe, expect, it, vi } from "vitest";
import { I18nProvider } from "../../i18n";
import type {
  AppUpdateView,
  CvePackUpdatePreview,
  CvePackView,
  DataInventory,
} from "../../platform/api";
import { AppUpdatePanel } from "./AppUpdatePanel";
import { CvePackUpdatePanel } from "./CvePackUpdatePanel";
import { DataCleanupPanel } from "./DataCleanupPanel";
import type { SettingsLifecycle } from "./useSettingsLifecycle";

function lifecycle(overrides: Partial<SettingsLifecycle> = {}): SettingsLifecycle {
  return {
    signer: { publicKey: "ab".repeat(32), fingerprint: "bd26765bad87c30b" },
    about: null,
    aboutLoading: false,
    aboutError: "",
    inventory: null,
    inventoryLoading: false,
    inventoryError: "",
    cvePreview: null,
    cveBusy: false,
    cveError: "",
    cveNotice: null,
    appUpdate: null,
    appUpdateChecking: false,
    appUpdateError: "",
    cleanupBusy: false,
    cleanupError: "",
    cleanupNotice: null,
    open: vi.fn(async () => undefined),
    refreshInventory: vi.fn(async () => undefined),
    previewCveUpdate: vi.fn(async () => undefined),
    installCveUpdate: vi.fn(async () => undefined),
    resetCveUpdate: vi.fn(async () => undefined),
    clearCvePreview: vi.fn(),
    checkAppUpdate: vi.fn(async () => undefined),
    deleteAllData: vi.fn(async () => undefined),
    ...overrides,
  };
}

const bundledPack: CvePackView = {
  schema: "crucible.cve-pack/v1",
  packVersion: "2026.12.1",
  publishedAt: "2026-12-14",
  sourcesFetchedAt: "2026-12-14",
  license: "GPL-3.0-or-later",
  entriesSha256: "a".repeat(64),
  mode: "safe",
  source: "bundled",
  packSha256: "b".repeat(64),
  signerFingerprint: null,
  installedAt: null,
  entries: [],
};

const preview: CvePackUpdatePreview = {
  path: "/tmp/update.cvepack.json",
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
  payloadBytes: 12000,
};

const appUpdate: AppUpdateView = {
  currentVersion: "0.1.0",
  latestVersion: "0.2.0",
  newer: true,
  publishedAt: "2026-12-18",
  notes: "First line\nSecond line",
  assets: [
    {
      name: "crucible-0.2.0-1-x86_64.pkg.tar.zst",
      url: "https://github.com/Santolass06/crucible/releases/download/v0.2.0/crucible-0.2.0-1-x86_64.pkg.tar.zst",
      sha256: "f".repeat(64),
      sizeBytes: 1234,
    },
  ],
  signerFingerprint: "bd26765bad87c30b",
  manifestSha256: "1".repeat(64),
  checkedAt: 1000,
};

const inventory: DataInventory = {
  configDir: "~/.config/crucible",
  dataDir: "~/.local/share/crucible",
  stateDir: "~/.local/state/crucible",
  totalBytes: 2048,
  totalFiles: 2,
  categories: [
    { id: "settings", bytes: 1024, files: 1, path: "~/.config/crucible" },
    { id: "reports", bytes: 1024, files: 1, path: "~/.local/share/crucible" },
  ],
  counts: {
    projects: 2,
    jobs: 1,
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

describe("CvePackUpdatePanel", () => {
  it("previews a path, requires verification and confirmation, installs and resets", () => {
    const controller = lifecycle();
    const { rerender } = render(
      <I18nProvider language="en">
        <CvePackUpdatePanel lifecycle={controller} pack={bundledPack} />
      </I18nProvider>,
    );
    expect(screen.getByText("Version 2026.12.1")).toBeInTheDocument();
    expect(screen.getByText(/Pinned update key bd26765bad87c30b/)).toBeInTheDocument();
    fireEvent.change(screen.getByLabelText("Signed update file path"), {
      target: { value: "/tmp/update.cvepack.json" },
    });
    fireEvent.click(screen.getByRole("button", { name: /Preview update/i }));
    expect(controller.previewCveUpdate).toHaveBeenCalledWith("/tmp/update.cvepack.json");

    rerender(
      <I18nProvider language="en">
        <CvePackUpdatePanel lifecycle={lifecycle({ cvePreview: preview })} pack={bundledPack} />
      </I18nProvider>,
    );
    const install = screen.getByRole("button", { name: /Install signed update/i });
    expect(install).toBeDisabled();
    expect(screen.getByText(/12 entries · 13 variants/)).toBeInTheDocument();
    expect(screen.getByText(`Pack SHA-256 ${"c".repeat(64)}`)).toBeInTheDocument();
    const checkbox = screen.getByRole("checkbox", { name: /I reviewed this signed pack/i });
    fireEvent.click(checkbox);
    expect(install).not.toBeDisabled();
  });

  it("installs the previewed path and resets an installed pack", () => {
    const install = vi.fn(async () => undefined);
    const reset = vi.fn(async () => undefined);
    const { rerender } = render(
      <I18nProvider language="en">
        <CvePackUpdatePanel
          lifecycle={lifecycle({ cvePreview: preview, installCveUpdate: install })}
          pack={bundledPack}
        />
      </I18nProvider>,
    );
    fireEvent.click(screen.getByRole("checkbox", { name: /I reviewed this signed pack/i }));
    fireEvent.click(screen.getByRole("button", { name: /Install signed update/i }));
    expect(install).toHaveBeenCalledWith("/tmp/update.cvepack.json");

    rerender(
      <I18nProvider language="en">
        <CvePackUpdatePanel
          lifecycle={lifecycle({
            resetCveUpdate: reset,
            cveNotice: { kind: "reset", version: "2026.12.1" },
          })}
          pack={{
            ...bundledPack,
            packVersion: "2026.12.2",
            source: "installed",
            signerFingerprint: "bd26765bad87c30b",
            installedAt: 100,
          }}
        />
      </I18nProvider>,
    );
    expect(screen.getByText("Installed update")).toBeInTheDocument();
    expect(screen.getByText(/CVE pack restored to the bundled version 2026.12.1/)).toBeInTheDocument();
    fireEvent.click(screen.getByRole("button", { name: /Restore bundled pack/i }));
    expect(reset).toHaveBeenCalled();
  });

  it("refuses previews that are not newer and shows errors", () => {
    render(
      <I18nProvider language="en">
        <CvePackUpdatePanel
          lifecycle={lifecycle({
            cvePreview: { ...preview, newer: false, packVersion: "2026.12.1" },
            cveError: "signature is invalid",
          })}
          pack={bundledPack}
        />
      </I18nProvider>,
    );
    expect(screen.getByText(/Not newer than active pack 2026.12.1/)).toBeInTheDocument();
    expect(screen.getByRole("checkbox")).toBeDisabled();
    expect(screen.getByRole("button", { name: /Install signed update/i })).toBeDisabled();
    expect(screen.getByRole("alert")).toHaveTextContent("CVE pack update failed: signature is invalid");
  });
});

describe("AppUpdatePanel", () => {
  it("checks for a signed release and renders notes, checksums and manual command without links", () => {
    const check = vi.fn(async () => undefined);
    const { container, rerender } = render(
      <I18nProvider language="en">
        <AppUpdatePanel lifecycle={lifecycle({ checkAppUpdate: check })} />
      </I18nProvider>,
    );
    expect(screen.getByText(/Signed releases verify with pinned key bd26765bad87c30b/)).toBeInTheDocument();
    fireEvent.click(screen.getByRole("button", { name: /Check for updates/i }));
    expect(check).toHaveBeenCalled();

    rerender(
      <I18nProvider language="en">
        <AppUpdatePanel lifecycle={lifecycle({ appUpdate })} />
      </I18nProvider>,
    );
    expect(screen.getByText("Update available")).toBeInTheDocument();
    expect(screen.getByText(/First line/)).toBeInTheDocument();
    expect(screen.getByText(`SHA-256 ${"f".repeat(64)}`)).toBeInTheDocument();
    expect(
      screen.getByText(
        `sudo pacman -U ${appUpdate.assets[0].url}`,
      ),
    ).toBeInTheDocument();
    expect(screen.getByText(/No package was downloaded or installed/)).toBeInTheDocument();
    expect(container.querySelectorAll("a")).toHaveLength(0);
  });

  it("shows up to date and errors", () => {
    render(
      <I18nProvider language="en">
        <AppUpdatePanel
          lifecycle={lifecycle({
            appUpdate: { ...appUpdate, latestVersion: "0.1.0", newer: false },
            appUpdateError: "network down",
          })}
        />
      </I18nProvider>,
    );
    expect(screen.getByText("Up to date")).toBeInTheDocument();
    expect(screen.queryByText(/sudo pacman -U/)).not.toBeInTheDocument();
    expect(screen.getByRole("alert")).toHaveTextContent("Release check failed: network down");
  });
});

describe("DataCleanupPanel", () => {
  it("shows inventory and requires DELETE plus acknowledgement before deleting", () => {
    const remove = vi.fn(async () => undefined);
    render(
      <I18nProvider language="en">
        <DataCleanupPanel lifecycle={lifecycle({ inventory, deleteAllData: remove })} />
      </I18nProvider>,
    );
    expect(screen.getByText(/2 files · 2.0 KiB across 2 categories/)).toBeInTheDocument();
    expect(screen.getByText(/2 projects · 1 jobs/)).toBeInTheDocument();
    expect(screen.getByText("Reports")).toBeInTheDocument();
    const button = screen.getByRole("button", { name: /Delete everything/i });
    expect(button).toBeDisabled();
    const input = screen.getByLabelText("Type DELETE to confirm");
    const checkbox = screen.getByRole("checkbox", { name: /I understand all local Crucible data/i });
    fireEvent.change(input, { target: { value: "delete" } });
    fireEvent.click(checkbox);
    expect(button).toBeDisabled();
    fireEvent.change(input, { target: { value: "DELETE" } });
    expect(button).not.toBeDisabled();
    fireEvent.click(button);
    expect(remove).toHaveBeenCalledWith("DELETE");
  });

  it("renders cleanup errors and notices", () => {
    render(
      <I18nProvider language="en">
        <DataCleanupPanel
          lifecycle={lifecycle({
            cleanupError: "stop active jobs before deleting local data",
            cleanupNotice: { removedFiles: 4, removedBytes: 2048, rowsCleared: 3 },
          })}
        />
      </I18nProvider>,
    );
    expect(screen.getByRole("alert")).toHaveTextContent(
      "Local data was not deleted: stop active jobs before deleting local data",
    );
    expect(screen.getByRole("status")).toHaveTextContent(
      "Deleted 4 files (2.0 KiB) and 3 rows. Settings were reset; the first-run terms gate is back.",
    );
  });
});
