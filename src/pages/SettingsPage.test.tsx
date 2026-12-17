import { fireEvent, render, screen } from "@testing-library/react";
import { describe, expect, it, vi } from "vitest";
import { I18nProvider } from "../i18n";
import type { SettingsLifecycle } from "../features/settings/useSettingsLifecycle";
import type { AppInfo, Settings } from "../platform/api";
import { SettingsPage } from "./SettingsPage";

const info: AppInfo = {
  name: "Crucible",
  version: "0.1.0",
  license: "GPL-3.0",
  arch: "x86_64",
  os: "linux",
  terms_version: "2026-12-14",
};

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

function settings(overrides: Partial<Settings> = {}): Settings {
  return {
    safety_mode: "safe",
    terms_accepted_version: "2026-12-14",
    theme: "dark",
    active_project_id: "scratch",
    ble_privacy_level: "a",
    allow_unsigned_lab_packages: false,
    language: "en",
    ...overrides,
  };
}

describe("SettingsPage BLE privacy", () => {
  it("shows all privacy levels, the selected summary and never persists keys", () => {
    const onBlePrivacyChange = vi.fn();
    render(
      <SettingsPage
        info={info}
        settings={settings({ ble_privacy_level: "b" })}
        theme="dark"
        cvePack={null}
        lifecycle={lifecycle()}
        safetySaving={false}
        blePrivacySaving={false}
        labPackagePolicySaving={false}
        languageSaving={false}
        onThemeChange={vi.fn()}
        onSafetyModeChange={vi.fn()}
        onBlePrivacyChange={onBlePrivacyChange}
        onLabPackagePolicyChange={vi.fn()}
        onLanguageChange={vi.fn()}
      />,
    );
    expect(screen.getByRole("button", { name: /A · Local only/i })).toBeInTheDocument();
    expect(screen.getByRole("button", { name: /B · Encrypted local recordings/i })).toHaveAttribute(
      "aria-pressed",
      "true",
    );
    expect(screen.getByRole("button", { name: /C · Normal HFP \+ explicit upload/i })).toBeInTheDocument();
    expect(screen.getAllByText(/encrypted at rest/i).length).toBeGreaterThan(0);
    expect(screen.getByText(/never persisted, logged, exported or uploaded at any privacy level/i)).toBeInTheDocument();
    fireEvent.click(screen.getByRole("button", { name: /C · Normal HFP/i }));
    expect(onBlePrivacyChange).toHaveBeenCalledWith("c");
  });

  it("disables privacy changes while saving", () => {
    const onBlePrivacyChange = vi.fn();
    render(
      <SettingsPage
        info={info}
        settings={settings()}
        theme="dark"
        cvePack={null}
        lifecycle={lifecycle()}
        safetySaving={false}
        blePrivacySaving
        labPackagePolicySaving={false}
        languageSaving={false}
        onThemeChange={vi.fn()}
        onSafetyModeChange={vi.fn()}
        onBlePrivacyChange={onBlePrivacyChange}
        onLabPackagePolicyChange={vi.fn()}
        onLanguageChange={vi.fn()}
      />,
    );
    expect(screen.getByRole("button", { name: /A · Local only/i })).toBeDisabled();
    expect(screen.getByRole("button", { name: /B · Encrypted local recordings/i })).toBeDisabled();
    expect(screen.getByRole("button", { name: /C · Normal HFP/i })).toBeDisabled();
  });
});

describe("SettingsPage lab packages", () => {
  it("defaults to denying unsigned packages and toggles the policy", () => {
    const onLabPackagePolicyChange = vi.fn();
    render(
      <SettingsPage
        info={info}
        settings={settings()}
        theme="dark"
        cvePack={null}
        lifecycle={lifecycle()}
        safetySaving={false}
        blePrivacySaving={false}
        labPackagePolicySaving={false}
        languageSaving={false}
        onThemeChange={vi.fn()}
        onSafetyModeChange={vi.fn()}
        onBlePrivacyChange={vi.fn()}
        onLabPackagePolicyChange={onLabPackagePolicyChange}
        onLanguageChange={vi.fn()}
      />,
    );
    expect(screen.getByText(/Signed or trust once/i)).toBeInTheDocument();
    const checkbox = screen.getByRole("checkbox", { name: /Allow unsigned packages globally/i });
    expect(checkbox).not.toBeChecked();
    fireEvent.click(checkbox);
    expect(onLabPackagePolicyChange).toHaveBeenCalledWith(true);
  });

  it("disables the policy toggle while saving", () => {
    render(
      <SettingsPage
        info={info}
        settings={settings({ allow_unsigned_lab_packages: true })}
        theme="dark"
        cvePack={null}
        lifecycle={lifecycle()}
        safetySaving={false}
        blePrivacySaving={false}
        labPackagePolicySaving
        languageSaving={false}
        onThemeChange={vi.fn()}
        onSafetyModeChange={vi.fn()}
        onBlePrivacyChange={vi.fn()}
        onLabPackagePolicyChange={vi.fn()}
        onLanguageChange={vi.fn()}
      />,
    );
    expect(screen.getByRole("checkbox", { name: /Allow unsigned packages globally/i })).toBeDisabled();
  });
});

describe("SettingsPage language", () => {
  it("switches language and renders pt-PT catalog strings", () => {
    const onLanguageChange = vi.fn();
    const { rerender } = render(
      <I18nProvider language="en">
        <SettingsPage
          info={info}
          settings={settings()}
          theme="dark"
          cvePack={null}
          lifecycle={lifecycle()}
          safetySaving={false}
          blePrivacySaving={false}
          labPackagePolicySaving={false}
          languageSaving={false}
          onThemeChange={vi.fn()}
          onSafetyModeChange={vi.fn()}
          onBlePrivacyChange={vi.fn()}
          onLabPackagePolicyChange={vi.fn()}
          onLanguageChange={onLanguageChange}
        />
      </I18nProvider>,
    );
    expect(screen.getByRole("heading", { name: "Settings" })).toBeInTheDocument();
    fireEvent.click(screen.getByRole("button", { name: "Português (Portugal)" }));
    expect(onLanguageChange).toHaveBeenCalledWith("pt-PT");
    expect(screen.getByRole("button", { name: "Português (Portugal)" })).toHaveAttribute(
      "aria-pressed",
      "false",
    );
    rerender(
      <I18nProvider language="pt-PT">
        <SettingsPage
          info={info}
          settings={settings({ language: "pt-PT" })}
          theme="dark"
          cvePack={null}
          lifecycle={lifecycle()}
          safetySaving={false}
          blePrivacySaving={false}
          labPackagePolicySaving={false}
          languageSaving={false}
          onThemeChange={vi.fn()}
          onSafetyModeChange={vi.fn()}
          onBlePrivacyChange={vi.fn()}
          onLabPackagePolicyChange={vi.fn()}
          onLanguageChange={onLanguageChange}
        />
      </I18nProvider>,
    );
    expect(screen.getByRole("heading", { name: "Definições" })).toBeInTheDocument();
    expect(screen.getByRole("button", { name: "Português (Portugal)" })).toHaveAttribute(
      "aria-pressed",
      "true",
    );
    expect(screen.getByText(/Pacotes de laboratório/)).toBeInTheDocument();
    expect(screen.getByText(/nunca são guardadas, registadas, exportadas ou enviadas/i)).toBeInTheDocument();
  });
});

describe("SettingsPage About and lifecycle sections", () => {
  it("renders upstream details, embedded legal documents and the new sections", () => {
    const about = {
      name: "Crucible",
      version: "0.1.0",
      license: "GPL-3.0-only",
      upstreamProject: "StrykerOSS",
      upstreamUrl: "https://github.com/zalexdev/strykerapp",
      upstreamCommit: "7590566",
      upstreamLicense: "GNU General Public License v3.0",
      documents: [
        {
          id: "license",
          title: "GNU General Public License v3.0",
          bytes: 35149,
          sha256: "a".repeat(64),
          content: "GNU GENERAL PUBLIC LICENSE Version 3",
        },
      ],
    };
    render(
      <I18nProvider language="en">
        <SettingsPage
          info={info}
          settings={settings()}
          theme="dark"
          cvePack={null}
          lifecycle={lifecycle({ about })}
          safetySaving={false}
          blePrivacySaving={false}
          labPackagePolicySaving={false}
          languageSaving={false}
          onThemeChange={vi.fn()}
          onSafetyModeChange={vi.fn()}
          onBlePrivacyChange={vi.fn()}
          onLabPackagePolicyChange={vi.fn()}
          onLanguageChange={vi.fn()}
        />
      </I18nProvider>,
    );
    expect(screen.getByRole("heading", { name: "CVE pack updates" })).toBeInTheDocument();
    expect(screen.getByRole("heading", { name: "Delete local data" })).toBeInTheDocument();
    expect(screen.getByRole("heading", { name: "App updates" })).toBeInTheDocument();
    expect(screen.getByText(/StrykerOSS · commit 7590566/)).toBeInTheDocument();
    expect(screen.getByText("Embedded legal and license documents")).toBeInTheDocument();
    expect(screen.getByText("GNU General Public License v3.0")).toBeInTheDocument();
    expect(screen.getByText("GNU GENERAL PUBLIC LICENSE Version 3")).toBeInTheDocument();
  });
});
