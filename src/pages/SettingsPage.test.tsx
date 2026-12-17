import { fireEvent, render, screen } from "@testing-library/react";
import { describe, expect, it, vi } from "vitest";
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

function settings(overrides: Partial<Settings> = {}): Settings {
  return {
    safety_mode: "safe",
    terms_accepted_version: "2026-12-14",
    theme: "dark",
    active_project_id: "scratch",
    ble_privacy_level: "a",
    allow_unsigned_lab_packages: false,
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
        safetySaving={false}
        blePrivacySaving={false}
        labPackagePolicySaving={false}
        onThemeChange={vi.fn()}
        onSafetyModeChange={vi.fn()}
        onBlePrivacyChange={onBlePrivacyChange}
        onLabPackagePolicyChange={vi.fn()}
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
        safetySaving={false}
        blePrivacySaving
        labPackagePolicySaving={false}
        onThemeChange={vi.fn()}
        onSafetyModeChange={vi.fn()}
        onBlePrivacyChange={onBlePrivacyChange}
        onLabPackagePolicyChange={vi.fn()}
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
        safetySaving={false}
        blePrivacySaving={false}
        labPackagePolicySaving={false}
        onThemeChange={vi.fn()}
        onSafetyModeChange={vi.fn()}
        onBlePrivacyChange={vi.fn()}
        onLabPackagePolicyChange={onLabPackagePolicyChange}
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
        safetySaving={false}
        blePrivacySaving={false}
        labPackagePolicySaving
        onThemeChange={vi.fn()}
        onSafetyModeChange={vi.fn()}
        onBlePrivacyChange={vi.fn()}
        onLabPackagePolicyChange={vi.fn()}
      />,
    );
    expect(screen.getByRole("checkbox", { name: /Allow unsigned packages globally/i })).toBeDisabled();
  });
});
