import type { AppInfo, BlePrivacyLevel, Settings } from "../platform/api";
import type { SafetyMode } from "../features/safety/model";
import {
  ACCOUNT_KEY_NEVER_PERSISTED_NOTE,
  BLE_PRIVACY_LEVELS,
  blePrivacySummary,
} from "../features/ble/model";
import { Badge } from "../components/Badge";
import { Icon } from "../components/Icon";
import { PageHeader } from "../components/PageHeader";
import { SafetyModeControl } from "../components/SafetyModeControl";
import {
  SAFETY_ICONS,
  SAFETY_LABELS,
  SAFETY_NEVER_GATES,
  SAFETY_SCOPE,
  SAFETY_TONES,
} from "../components/safety";
import { Section } from "../components/Section";

type SettingsPageProps = {
  info: AppInfo;
  settings: Settings;
  theme: "dark" | "light";
  safetySaving: boolean;
  blePrivacySaving: boolean;
  labPackagePolicySaving: boolean;
  onThemeChange: (theme: "dark" | "light") => void;
  onSafetyModeChange: (mode: SafetyMode) => void;
  onBlePrivacyChange: (level: BlePrivacyLevel) => void;
  onLabPackagePolicyChange: (allowUnsigned: boolean) => void;
};

export function SettingsPage({
  info,
  settings,
  theme,
  safetySaving,
  blePrivacySaving,
  labPackagePolicySaving,
  onThemeChange,
  onSafetyModeChange,
  onBlePrivacyChange,
  onLabPackagePolicyChange,
}: SettingsPageProps) {
  const termsCurrent = settings.terms_accepted_version === info.terms_version;
  const mode = settings.safety_mode;
  const blePrivacy = settings.ble_privacy_level;

  return (
    <div className="page settings-page">
      <PageHeader
        eyebrow="Configuration"
        title="Settings"
        description="Appearance, the global Safety Mode, evidence levels, terms, and local data paths. Values marked M1 are placeholders in this build."
        actions={
          <Badge tone="neutral" icon="info">
            Local settings
          </Badge>
        }
      />

      <div className="settings-stack">
        <Section title="Appearance" description="One system, two surfaces: Graphite Ledger dark and warm porcelain light.">
          <div className="settings-rows">
            <div className="setting-row">
              <div className="setting-copy">
                <strong>Theme</strong>
                <p>Dark is the default. Light keeps the steel interaction accent and the same safety colors.</p>
              </div>
              <div className="setting-control">
                <div className="segmented" role="group" aria-label="Theme">
                  <button
                    type="button"
                    className={`segment${theme === "dark" ? " is-active" : ""}`}
                    aria-pressed={theme === "dark"}
                    onClick={() => onThemeChange("dark")}
                  >
                    <Icon name="moon" size={14} />
                    Dark
                  </button>
                  <button
                    type="button"
                    className={`segment${theme === "light" ? " is-active" : ""}`}
                    aria-pressed={theme === "light"}
                    onClick={() => onThemeChange("light")}
                  >
                    <Icon name="sun" size={14} />
                    Light
                  </button>
                </div>
                <span className="setting-hint">Saved locally in this build; backend settings write arrives in M1.</span>
              </div>
            </div>
          </div>
        </Section>

        <Section
          title="Safety Mode"
          description="Normal-app CVE content only. The lab and Metasploit are separate surfaces."
          actions={
            <Badge tone={SAFETY_TONES[mode]} icon={SAFETY_ICONS[mode]}>
              {SAFETY_LABELS[mode]}
            </Badge>
          }
        >
          <div className="settings-rows">
            <div className="setting-row is-stacked">
              <div className="setting-copy">
                <strong>Mode</strong>
                <p>{SAFETY_SCOPE}</p>
              </div>
              <div className="setting-control">
                <SafetyModeControl
                  value={mode}
                  onChange={onSafetyModeChange}
                  disabled={safetySaving}
                  layout="segments"
                />
                <span className="setting-hint">
                  No per-action consent. Switching down to Safe cancels normal-app jobs above the new
                  mode.
                </span>
              </div>
            </div>
            {mode === "destructive" ? (
              <div className="setting-row is-stacked">
                <div className="inline-warning" role="status">
                  <Icon name="octagon-alert" size={16} />
                  <span>
                    Normal-app CVE checks can affect availability in Destructive mode. A hatched rule
                    stays visible under the top bar.
                  </span>
                </div>
              </div>
            ) : null}
            <div className="setting-row">
              <div className="setting-copy">
                <strong>Does not gate</strong>
                <p>These surfaces keep their own rules and are never hidden by Safety Mode.</p>
              </div>
              <div className="setting-control">
                <ul className="plain-list">
                  {SAFETY_NEVER_GATES.map((item) => (
                    <li key={item}>
                      <span className="plain-list-dot" aria-hidden="true" />
                      {item}
                    </li>
                  ))}
                </ul>
              </div>
            </div>
          </div>
        </Section>

        <Section
          title="BLE privacy"
          description="HFP Audio Gateway capture scope, local recording protection and explicit upload policy. Account keys stay never persisted."
          actions={<Badge tone={blePrivacy === "a" ? "neutral" : blePrivacy === "b" ? "info" : "warn"}>Privacy {blePrivacy.toUpperCase()}</Badge>}
        >
          <div className="settings-rows">
            <div className="setting-row is-stacked">
              <div className="setting-copy">
                <strong>Privacy level</strong>
                <p>{blePrivacySummary(blePrivacy)}</p>
              </div>
              <div className="setting-control">
                <div className="segmented" role="group" aria-label="BLE privacy level">
                  {BLE_PRIVACY_LEVELS.map((entry) => (
                    <button
                      key={entry.id}
                      type="button"
                      className={`segment${blePrivacy === entry.id ? " is-active" : ""}`}
                      aria-pressed={blePrivacy === entry.id}
                      onClick={() => onBlePrivacyChange(entry.id)}
                      disabled={blePrivacySaving}
                    >
                      {entry.label}
                    </button>
                  ))}
                </div>
                <span className="setting-hint">
                  Changing privacy level stops any active HFP AG capture and discards its unkept file.
                </span>
              </div>
            </div>
            <div className="setting-row is-stacked">
              <div className="inline-warning" role="note">
                <Icon name="shield" size={16} />
                <span>{ACCOUNT_KEY_NEVER_PERSISTED_NOTE}</span>
              </div>
            </div>
          </div>
        </Section>

        <Section
          title="Lab packages"
          description="Signed .crucible packages verify against a pinned Ed25519 signer key; unsigned packages need a global policy or an explicit one-time trust at import."
          actions={
            <Badge tone={settings.allow_unsigned_lab_packages ? "warn" : "neutral"}>
              {settings.allow_unsigned_lab_packages ? "Unsigned allowed" : "Signed or trust once"}
            </Badge>
          }
        >
          <div className="settings-rows">
            <div className="setting-row">
              <div className="setting-copy">
                <strong>Allow unsigned lab packages</strong>
                <p>
                  When off (default), an unsigned .crucible package can only be imported after a one-time trust
                  checkbox. Signed packages still require pinning an unknown signer key.
                </p>
              </div>
              <div className="setting-control">
                <label className="lab-check">
                  <input
                    type="checkbox"
                    checked={settings.allow_unsigned_lab_packages}
                    disabled={labPackagePolicySaving}
                    onChange={(event) => onLabPackagePolicyChange(event.target.checked)}
                  />
                  Allow unsigned packages globally
                </label>
                <span className="setting-hint">
                  Imported labs are installed privately and never started automatically. No package is uploaded.
                </span>
              </div>
            </div>
          </div>
        </Section>

        <Section title="Evidence and audit" description="What a run records, and what stays out of the log.">
          <div className="settings-rows">
            <div className="setting-row">
              <div className="setting-copy">
                <strong>Evidence level</strong>
                <p>Minimal, Standard, Full, or Custom. Full evidence is local 0600 with a warning.</p>
              </div>
              <div className="setting-control">
                <select className="input" defaultValue="standard" disabled aria-label="Evidence level">
                  <option value="minimal">Minimal</option>
                  <option value="standard">Standard</option>
                  <option value="full">Full</option>
                  <option value="custom">Custom</option>
                </select>
                <Badge tone="neutral">M1</Badge>
              </div>
            </div>
            <div className="setting-row">
              <div className="setting-copy">
                <strong>Audit level</strong>
                <p>Default records metadata only. Full audit stores command output locally with a warning.</p>
              </div>
              <div className="setting-control">
                <select className="input" defaultValue="metadata" disabled aria-label="Audit level">
                  <option value="metadata">Metadata only</option>
                  <option value="full">Full command and output</option>
                </select>
                <Badge tone="neutral">M1</Badge>
              </div>
            </div>
            <div className="setting-row is-stacked">
              <p className="muted-note">
                Evidence and audit storage land with the runner in M1. Secrets are redacted before
                JSONL is written or exported; nothing is uploaded.
              </p>
            </div>
          </div>
        </Section>

        <Section title="Terms and acceptance" description="Accepted once per TERMS.md version.">
          <div className="settings-rows">
            <div className="setting-row">
              <div className="setting-copy">
                <strong>Status</strong>
                <p>A new version requires one re-acceptance. It never re-prompts per run.</p>
              </div>
              <div className="setting-control">
                <Badge
                  tone={termsCurrent ? "safe" : "warn"}
                  icon={termsCurrent ? "check" : "triangle-alert"}
                >
                  {termsCurrent ? "Accepted" : "Re-acceptance required"}
                </Badge>
              </div>
            </div>
            <div className="setting-row">
              <div className="setting-copy">
                <strong>Versions</strong>
                <p>Stored with the app settings as <code>terms_accepted_version</code>.</p>
              </div>
              <dl className="kv-list setting-control">
                <div>
                  <dt>Accepted</dt>
                  <dd className="mono">{settings.terms_accepted_version ?? "Not accepted"}</dd>
                </div>
                <div>
                  <dt>Required</dt>
                  <dd className="mono">{info.terms_version}</dd>
                </div>
              </dl>
            </div>
          </div>
        </Section>

        <Section title="Data" description="Everything stays local to this machine.">
          <div className="settings-rows">
            <div className="setting-row">
              <div className="setting-copy">
                <strong>Paths</strong>
                <p>Settings and data live outside the repository. Evidence and captures are never committed.</p>
              </div>
              <div className="setting-control">
                <div className="path-list">
                  <div>
                    <span>Settings</span>
                    <code>~/.config/crucible/settings.json</code>
                  </div>
                  <div>
                    <span>Data</span>
                    <code>~/.local/share/crucible/</code>
                  </div>
                </div>
              </div>
            </div>
            <div className="setting-row is-stacked">
              <p className="muted-note">
                Audit logs default to metadata and local 0600 permissions. Full audit is an explicit
                level with a warning. Redaction runs before write and export.
              </p>
            </div>
          </div>
        </Section>

        <Section title="About" description="Build details and license.">
          <dl className="about-grid">
            <div>
              <dt>Application</dt>
              <dd>
                {info.name} {info.version}
              </dd>
            </div>
            <div>
              <dt>License</dt>
              <dd>{info.license}</dd>
            </div>
            <div>
              <dt>Platform</dt>
              <dd className="mono">
                {info.os} / {info.arch}
              </dd>
            </div>
            <div>
              <dt>Safety scope</dt>
              <dd>Normal app only</dd>
            </div>
            <div>
              <dt>Attribution</dt>
              <dd>ATTRIBUTION.md · THIRD-PARTY-NOTICES.md</dd>
            </div>
            <div>
              <dt>Terms version</dt>
              <dd className="mono">{info.terms_version}</dd>
            </div>
          </dl>
        </Section>
      </div>
    </div>
  );
}
