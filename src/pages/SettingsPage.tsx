import type {
  AppInfo,
  BlePrivacyLevel,
  CvePackView,
  Language,
  Settings,
} from "../platform/api";
import type { SafetyMode } from "../features/safety/model";
import { Badge } from "../components/Badge";
import { Icon } from "../components/Icon";
import { PageHeader } from "../components/PageHeader";
import { SafetyModeControl } from "../components/SafetyModeControl";
import {
  SAFETY_ICONS,
  SAFETY_LABEL_KEYS,
  SAFETY_NEVER_GATE_KEYS,
  SAFETY_TONES,
} from "../components/safety";
import { Section } from "../components/Section";
import { formatBytes, shortDigest } from "../features/cve/model";
import { AppUpdatePanel } from "../features/settings/AppUpdatePanel";
import { CvePackUpdatePanel } from "../features/settings/CvePackUpdatePanel";
import { DataCleanupPanel } from "../features/settings/DataCleanupPanel";
import type { SettingsLifecycle } from "../features/settings/useSettingsLifecycle";
import { LANGUAGES, useI18n } from "../i18n";
import type { MessageKey } from "../i18n/en";

type SettingsPageProps = {
  info: AppInfo;
  settings: Settings;
  theme: "dark" | "light";
  cvePack: CvePackView | null;
  lifecycle: SettingsLifecycle;
  safetySaving: boolean;
  blePrivacySaving: boolean;
  labPackagePolicySaving: boolean;
  languageSaving: boolean;
  onThemeChange: (theme: "dark" | "light") => void;
  onSafetyModeChange: (mode: SafetyMode) => void;
  onBlePrivacyChange: (level: BlePrivacyLevel) => void;
  onLabPackagePolicyChange: (allowUnsigned: boolean) => void;
  onLanguageChange: (language: Language) => void;
};

const BLE_LEVEL_KEYS: Record<BlePrivacyLevel, { label: MessageKey; summary: MessageKey }> = {
  a: { label: "settings.ble.levelA.label", summary: "settings.ble.levelA.summary" },
  b: { label: "settings.ble.levelB.label", summary: "settings.ble.levelB.summary" },
  c: { label: "settings.ble.levelC.label", summary: "settings.ble.levelC.summary" },
};

const BLE_LEVELS: BlePrivacyLevel[] = ["a", "b", "c"];

export function SettingsPage({
  info,
  settings,
  theme,
  cvePack,
  lifecycle,
  safetySaving,
  blePrivacySaving,
  labPackagePolicySaving,
  languageSaving,
  onThemeChange,
  onSafetyModeChange,
  onBlePrivacyChange,
  onLabPackagePolicyChange,
  onLanguageChange,
}: SettingsPageProps) {
  const { t } = useI18n();
  const termsCurrent = settings.terms_accepted_version === info.terms_version;
  const mode = settings.safety_mode;
  const blePrivacy = settings.ble_privacy_level;

  return (
    <div className="page settings-page">
      <PageHeader
        eyebrow={t("settings.eyebrow")}
        title={t("settings.title")}
        description={t("settings.description")}
        actions={
          <Badge tone="neutral" icon="info">
            {t("settings.localBadge")}
          </Badge>
        }
      />

      <div className="settings-stack">
        <Section title={t("settings.appearance.title")} description={t("settings.appearance.description")}>
          <div className="settings-rows">
            <div className="setting-row">
              <div className="setting-copy">
                <strong>{t("settings.theme.title")}</strong>
                <p>{t("settings.theme.description")}</p>
              </div>
              <div className="setting-control">
                <div className="segmented" role="group" aria-label={t("settings.theme.group")}>
                  <button
                    type="button"
                    className={`segment${theme === "dark" ? " is-active" : ""}`}
                    aria-pressed={theme === "dark"}
                    onClick={() => onThemeChange("dark")}
                  >
                    <Icon name="moon" size={14} />
                    {t("settings.theme.dark")}
                  </button>
                  <button
                    type="button"
                    className={`segment${theme === "light" ? " is-active" : ""}`}
                    aria-pressed={theme === "light"}
                    onClick={() => onThemeChange("light")}
                  >
                    <Icon name="sun" size={14} />
                    {t("settings.theme.light")}
                  </button>
                </div>
                <span className="setting-hint">{t("settings.theme.hint")}</span>
              </div>
            </div>
          </div>
        </Section>

        <Section title={t("language.heading")} description={t("language.description")}>
          <div className="settings-rows">
            <div className="setting-row">
              <div className="setting-copy">
                <strong>{t("language.label")}</strong>
                <p>{t("language.ptPT")} · English</p>
              </div>
              <div className="setting-control">
                <div className="segmented" role="group" aria-label={t("language.label")}>
                  {LANGUAGES.map((entry) => (
                    <button
                      key={entry.id}
                      type="button"
                      className={`segment${settings.language === entry.id ? " is-active" : ""}`}
                      aria-pressed={settings.language === entry.id}
                      disabled={languageSaving}
                      onClick={() => onLanguageChange(entry.id)}
                    >
                      {t(entry.labelKey)}
                    </button>
                  ))}
                </div>
                <span className="setting-hint">{t("language.hint")}</span>
              </div>
            </div>
          </div>
        </Section>

        <Section
          title={t("settings.safety.title")}
          description={t("settings.safety.description")}
          actions={
            <Badge tone={SAFETY_TONES[mode]} icon={SAFETY_ICONS[mode]}>
              {t(SAFETY_LABEL_KEYS[mode])}
            </Badge>
          }
        >
          <div className="settings-rows">
            <div className="setting-row is-stacked">
              <div className="setting-copy">
                <strong>{t("settings.safety.mode")}</strong>
                <p>{t("safety.scope")}</p>
              </div>
              <div className="setting-control">
                <SafetyModeControl
                  value={mode}
                  onChange={onSafetyModeChange}
                  disabled={safetySaving}
                  layout="segments"
                />
                <span className="setting-hint">{t("settings.safety.hint")}</span>
              </div>
            </div>
            {mode === "destructive" ? (
              <div className="setting-row is-stacked">
                <div className="inline-warning" role="status">
                  <Icon name="octagon-alert" size={16} />
                  <span>{t("settings.safety.destructiveWarning")}</span>
                </div>
              </div>
            ) : null}
            <div className="setting-row">
              <div className="setting-copy">
                <strong>{t("settings.safety.doesNotGate")}</strong>
                <p>{t("settings.safety.doesNotGateDescription")}</p>
              </div>
              <div className="setting-control">
                <ul className="plain-list">
                  {SAFETY_NEVER_GATE_KEYS.map((key) => (
                    <li key={key}>
                      <span className="plain-list-dot" aria-hidden="true" />
                      {t(key)}
                    </li>
                  ))}
                </ul>
              </div>
            </div>
          </div>
        </Section>

        <Section
          title={t("settings.ble.title")}
          description={t("settings.ble.description")}
          actions={
            <Badge tone={blePrivacy === "a" ? "neutral" : blePrivacy === "b" ? "info" : "warn"}>
              {t("settings.ble.badge", { level: blePrivacy.toUpperCase() })}
            </Badge>
          }
        >
          <div className="settings-rows">
            <div className="setting-row is-stacked">
              <div className="setting-copy">
                <strong>{t("settings.ble.level")}</strong>
                <p>{t(BLE_LEVEL_KEYS[blePrivacy].summary)}</p>
              </div>
              <div className="setting-control">
                <div className="segmented" role="group" aria-label={t("settings.ble.group")}>
                  {BLE_LEVELS.map((level) => (
                    <button
                      key={level}
                      type="button"
                      className={`segment${blePrivacy === level ? " is-active" : ""}`}
                      aria-pressed={blePrivacy === level}
                      onClick={() => onBlePrivacyChange(level)}
                      disabled={blePrivacySaving}
                    >
                      {t(BLE_LEVEL_KEYS[level].label)}
                    </button>
                  ))}
                </div>
                <span className="setting-hint">{t("settings.ble.hint")}</span>
              </div>
            </div>
            <div className="setting-row is-stacked">
              <div className="inline-warning" role="note">
                <Icon name="shield" size={16} />
                <span>{t("settings.ble.neverKey")}</span>
              </div>
            </div>
          </div>
        </Section>

        <Section
          title={t("settings.labPackages.title")}
          description={t("settings.labPackages.description")}
          actions={
            <Badge tone={settings.allow_unsigned_lab_packages ? "warn" : "neutral"}>
              {settings.allow_unsigned_lab_packages
                ? t("settings.labPackages.allowed")
                : t("settings.labPackages.denied")}
            </Badge>
          }
        >
          <div className="settings-rows">
            <div className="setting-row">
              <div className="setting-copy">
                <strong>{t("settings.labPackages.label")}</strong>
                <p>{t("settings.labPackages.copy")}</p>
              </div>
              <div className="setting-control">
                <label className="lab-check">
                  <input
                    type="checkbox"
                    checked={settings.allow_unsigned_lab_packages}
                    disabled={labPackagePolicySaving}
                    onChange={(event) => onLabPackagePolicyChange(event.target.checked)}
                  />
                  {t("settings.labPackages.checkbox")}
                </label>
                <span className="setting-hint">{t("settings.labPackages.hint")}</span>
              </div>
            </div>
          </div>
        </Section>

        <CvePackUpdatePanel lifecycle={lifecycle} pack={cvePack} />

        <Section
          title={t("settings.evidence.title")} description={t("settings.evidence.description")}>
          <div className="settings-rows">
            <div className="setting-row">
              <div className="setting-copy">
                <strong>{t("settings.evidence.level")}</strong>
                <p>{t("settings.evidence.levelCopy")}</p>
              </div>
              <div className="setting-control">
                <select
                  className="input"
                  defaultValue="standard"
                  disabled
                  aria-label={t("settings.evidence.levelAria")}
                >
                  <option value="minimal">{t("settings.evidence.minimal")}</option>
                  <option value="standard">{t("settings.evidence.standard")}</option>
                  <option value="full">{t("settings.evidence.full")}</option>
                  <option value="custom">{t("settings.evidence.custom")}</option>
                </select>
                <Badge tone="neutral">M1</Badge>
              </div>
            </div>
            <div className="setting-row">
              <div className="setting-copy">
                <strong>{t("settings.evidence.auditLevel")}</strong>
                <p>{t("settings.evidence.auditCopy")}</p>
              </div>
              <div className="setting-control">
                <select
                  className="input"
                  defaultValue="metadata"
                  disabled
                  aria-label={t("settings.evidence.auditAria")}
                >
                  <option value="metadata">{t("settings.evidence.metadata")}</option>
                  <option value="full">{t("settings.evidence.auditFull")}</option>
                </select>
                <Badge tone="neutral">M1</Badge>
              </div>
            </div>
            <div className="setting-row is-stacked">
              <p className="muted-note">{t("settings.evidence.note")}</p>
            </div>
          </div>
        </Section>

        <Section title={t("settings.terms.title")} description={t("settings.terms.description")}>
          <div className="settings-rows">
            <div className="setting-row">
              <div className="setting-copy">
                <strong>{t("settings.terms.status")}</strong>
                <p>{t("settings.terms.statusCopy")}</p>
              </div>
              <div className="setting-control">
                <Badge
                  tone={termsCurrent ? "safe" : "warn"}
                  icon={termsCurrent ? "check" : "triangle-alert"}
                >
                  {termsCurrent ? t("settings.terms.accepted") : t("settings.terms.reaccept")}
                </Badge>
              </div>
            </div>
            <div className="setting-row">
              <div className="setting-copy">
                <strong>{t("settings.terms.versions")}</strong>
                <p>
                  {t("settings.terms.versionsCopy")} <code>terms_accepted_version</code>.
                </p>
              </div>
              <dl className="kv-list setting-control">
                <div>
                  <dt>{t("settings.terms.acceptedLabel")}</dt>
                  <dd className="mono">
                    {settings.terms_accepted_version ?? t("settings.terms.notAccepted")}
                  </dd>
                </div>
                <div>
                  <dt>{t("settings.terms.requiredLabel")}</dt>
                  <dd className="mono">{info.terms_version}</dd>
                </div>
              </dl>
            </div>
          </div>
        </Section>

        <Section title={t("settings.data.title")} description={t("settings.data.description")}>
          <div className="settings-rows">
            <div className="setting-row">
              <div className="setting-copy">
                <strong>{t("settings.data.paths")}</strong>
                <p>{t("settings.data.pathsCopy")}</p>
              </div>
              <div className="setting-control">
                <div className="path-list">
                  <div>
                    <span>{t("settings.data.settingsLabel")}</span>
                    <code>~/.config/crucible/settings.json</code>
                  </div>
                  <div>
                    <span>{t("settings.data.dataLabel")}</span>
                    <code>~/.local/share/crucible/</code>
                  </div>
                </div>
              </div>
            </div>
            <div className="setting-row is-stacked">
              <p className="muted-note">{t("settings.data.note")}</p>
            </div>
          </div>
        </Section>

        <DataCleanupPanel lifecycle={lifecycle} />

        <AppUpdatePanel lifecycle={lifecycle} />

        <Section title={t("settings.setup.title")} description={t("settings.setup.description")}>
          <div className="settings-rows">
            <div className="setting-row">
              <div className="setting-copy">
                <strong>{t("settings.setup.helper")}</strong>
                <p>{t("settings.setup.helperCopy")}</p>
              </div>
              <div className="setting-control">
                <code>/usr/lib/crucible/crucible-helper</code>
                <span className="setting-hint">0755 · root:root</span>
              </div>
            </div>
            <div className="setting-row">
              <div className="setting-copy">
                <strong>{t("settings.setup.polkit")}</strong>
                <p>{t("settings.setup.polkitCopy")}</p>
              </div>
              <div className="setting-control">
                <code>/usr/share/polkit-1/actions/com.santolass.crucible.helper.policy</code>
              </div>
            </div>
            <div className="setting-row">
              <div className="setting-copy">
                <strong>{t("settings.setup.sudo")}</strong>
                <p>{t("settings.setup.sudoCopy")}</p>
              </div>
              <div className="setting-control">
                <code>/usr/share/crucible/sudoers/crucible-helper.example</code>
              </div>
            </div>
            <div className="setting-row">
              <div className="setting-copy">
                <strong>{t("settings.setup.udev")}</strong>
                <p>{t("settings.setup.udevCopy")}</p>
              </div>
              <div className="setting-control">
                <code>/usr/share/crucible/udev/70-crucible-rfkill-uaccess.rules</code>
              </div>
            </div>
            <div className="setting-row is-stacked">
              <p className="muted-note">{t("settings.setup.docs")}</p>
            </div>
          </div>
        </Section>

        <Section title={t("settings.about.title")} description={t("settings.about.description")}>
          <dl className="about-grid">
            <div>
              <dt>{t("settings.about.application")}</dt>
              <dd>
                {info.name} {info.version}
              </dd>
            </div>
            <div>
              <dt>{t("settings.about.license")}</dt>
              <dd>{info.license}</dd>
            </div>
            <div>
              <dt>{t("settings.about.platform")}</dt>
              <dd className="mono">
                {info.os} / {info.arch}
              </dd>
            </div>
            <div>
              <dt>{t("settings.about.safetyScope")}</dt>
              <dd>{t("settings.about.safetyScopeValue")}</dd>
            </div>
            <div>
              <dt>{t("settings.about.attribution")}</dt>
              <dd>ATTRIBUTION.md · THIRD-PARTY-NOTICES.md</dd>
            </div>
            <div>
              <dt>{t("settings.about.termsVersion")}</dt>
              <dd className="mono">{info.terms_version}</dd>
            </div>
            <div>
              <dt>{t("settings.about.upstream")}</dt>
              <dd>
                {t("settings.about.upstreamValue", {
                  project: lifecycle.about?.upstreamProject ?? "StrykerOSS",
                  commit: lifecycle.about?.upstreamCommit ?? "7590566",
                  url: lifecycle.about?.upstreamUrl ?? "https://github.com/zalexdev/strykerapp",
                })}
              </dd>
            </div>
            <div>
              <dt>{t("settings.about.documentsTitle")}</dt>
              <dd>{t("settings.about.documentsDescription")}</dd>
            </div>
          </dl>
          {lifecycle.aboutLoading && !lifecycle.about ? (
            <p className="muted-note" role="status">
              {t("settings.about.loading")}
            </p>
          ) : null}
          {lifecycle.aboutError ? (
            <div className="inline-warning" role="alert">
              <Icon name="triangle-alert" size={16} />
              <span>{t("settings.about.error", { error: lifecycle.aboutError })}</span>
            </div>
          ) : null}
          {lifecycle.about ? (
            <div className="about-documents">
              {lifecycle.about.documents.map((document) => (
                <details key={document.id} className="about-document">
                  <summary>
                    <span>{document.title}</span>
                    <Badge tone="neutral">
                      {t("settings.about.documentMeta", {
                        bytes: formatBytes(document.bytes),
                        sha: shortDigest(document.sha256, 16),
                      })}
                    </Badge>
                  </summary>
                  <pre className="settings-pre">{document.content}</pre>
                </details>
              ))}
            </div>
          ) : null}
        </Section>
      </div>
    </div>
  );
}
