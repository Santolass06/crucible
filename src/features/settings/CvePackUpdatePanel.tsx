import { useState } from "react";
import { Badge } from "../../components/Badge";
import { Icon } from "../../components/Icon";
import { Section } from "../../components/Section";
import { formatBytes } from "../cve/model";
import { useI18n } from "../../i18n";
import type { CvePackView } from "../../platform/api";
import type { SettingsLifecycle } from "./useSettingsLifecycle";

type CvePackUpdatePanelProps = {
  lifecycle: SettingsLifecycle;
  pack: CvePackView | null;
};

export function CvePackUpdatePanel({ lifecycle, pack }: CvePackUpdatePanelProps) {
  const { t } = useI18n();
  const [path, setPath] = useState("");
  const [confirmed, setConfirmed] = useState(false);
  const installed = pack?.source === "installed";
  const preview = lifecycle.cvePreview;
  const canInstall = Boolean(preview?.newer) && confirmed && !lifecycle.cveBusy;

  return (
    <Section
      title={t("settings.cveUpdates.title")}
      description={t("settings.cveUpdates.description")}
      actions={<Badge tone={installed ? "info" : "neutral"}>{installed ? t("settings.cveUpdates.activeInstalled") : t("settings.cveUpdates.activeBundled")}</Badge>}
    >
      <div className="settings-rows">
        <div className="setting-row">
          <div className="setting-copy">
            <strong>{t("settings.cveUpdates.active")}</strong>
            <p>{t("settings.cveUpdates.resetHint")}</p>
          </div>
          <div className="setting-control">
            <Badge tone={installed ? "info" : "neutral"}>
              {t("settings.cveUpdates.version", { version: pack?.packVersion ?? "—" })}
            </Badge>
            {installed && pack?.signerFingerprint ? (
              <span className="setting-hint">
                {t("settings.cveUpdates.previewSigner", { fingerprint: pack.signerFingerprint })}
              </span>
            ) : null}
            {lifecycle.signer ? (
              <span className="setting-hint">
                {t("settings.cveUpdates.pinnedKey", { fingerprint: lifecycle.signer.fingerprint })}
              </span>
            ) : null}
            {installed ? (
              <button
                type="button"
                className="btn btn-sm"
                disabled={lifecycle.cveBusy}
                onClick={() => {
                  setConfirmed(false);
                  void lifecycle.resetCveUpdate();
                }}
              >
                <Icon name="refresh" size={14} />
                {t("settings.cveUpdates.reset")}
              </button>
            ) : null}
          </div>
        </div>

        <div className="setting-row is-stacked">
          <label className="field-label" htmlFor="cve-update-path">
            {t("settings.cveUpdates.pathLabel")}
          </label>
          <div className="inline-form">
            <input
              id="cve-update-path"
              className="input"
              type="text"
              value={path}
              placeholder={t("settings.cveUpdates.pathPlaceholder")}
              spellCheck={false}
              autoComplete="off"
              onChange={(event) => {
                setPath(event.target.value);
                setConfirmed(false);
                lifecycle.clearCvePreview();
              }}
            />
            <button
              type="button"
              className="btn btn-primary"
              disabled={lifecycle.cveBusy || path.trim().length === 0}
              onClick={() => {
                setConfirmed(false);
                void lifecycle.previewCveUpdate(path);
              }}
            >
              <Icon name="shield" size={14} />
              {lifecycle.cveBusy ? t("settings.cveUpdates.previewing") : t("settings.cveUpdates.preview")}
            </button>
          </div>
        </div>

        {lifecycle.cveError ? (
          <div className="inline-warning" role="alert">
            <Icon name="triangle-alert" size={16} />
            <span>{t("settings.cveUpdates.error", { error: lifecycle.cveError })}</span>
          </div>
        ) : null}

        {lifecycle.cveNotice ? (
          <div className="inline-notice" role="status">
            <Icon name="circle-check" size={16} />
            <span>
              {lifecycle.cveNotice.kind === "installed"
                ? t("settings.cveUpdates.noticeInstalled", { version: lifecycle.cveNotice.version })
                : t("settings.cveUpdates.noticeReset", { version: lifecycle.cveNotice.version })}
            </span>
          </div>
        ) : null}

        {preview ? (
          <div className="update-card" aria-label={t("settings.cveUpdates.previewTitle")}>
            <header className="update-card-head">
              <strong>{t("settings.cveUpdates.previewTitle")}</strong>
              <Badge tone={preview.newer ? "safe" : "warn"} icon={preview.newer ? "check" : "triangle-alert"}>
                {preview.newer
                  ? t("settings.cveUpdates.previewVersion", {
                      version: preview.packVersion,
                      current: preview.currentPackVersion,
                    })
                  : t("settings.cveUpdates.notNewer", { version: preview.currentPackVersion })}
              </Badge>
            </header>
            <dl className="kv-list">
              <div>
                <dt>{t("settings.cveUpdates.active")}</dt>
                <dd>
                  {t("settings.cveUpdates.previewEntries", {
                    entries: preview.entryCount,
                    variants: preview.variantCount,
                    bytes: formatBytes(preview.payloadBytes),
                  })}
                </dd>
              </div>
              <div>
                <dt>{t("settings.cveUpdates.previewMinApp", { version: preview.minAppVersion })}</dt>
                <dd>
                  {t("settings.cveUpdates.previewDates", {
                    published: preview.publishedAt,
                    sources: preview.sourcesFetchedAt,
                  })}
                </dd>
              </div>
              <div>
                <dt>{t("settings.cveUpdates.previewSigner", { fingerprint: preview.signerFingerprint })}</dt>
                <dd className="mono">{t("settings.cveUpdates.previewDigest", { digest: preview.packSha256 })}</dd>
              </div>
            </dl>
            <label className="lab-check">
              <input
                type="checkbox"
                checked={confirmed}
                disabled={!preview.newer || lifecycle.cveBusy}
                onChange={(event) => setConfirmed(event.target.checked)}
              />
              {t("settings.cveUpdates.confirm")}
            </label>
            <div className="update-card-actions">
              <button
                type="button"
                className="btn btn-primary"
                disabled={!canInstall}
                onClick={() => {
                  void lifecycle.installCveUpdate(preview.path);
                }}
              >
                <Icon name="shield" size={14} />
                {lifecycle.cveBusy ? t("settings.cveUpdates.installing") : t("settings.cveUpdates.install")}
              </button>
              <span className="setting-hint">
                {preview.newer ? t("settings.cveUpdates.installDisabled") : t("settings.cveUpdates.notPreviewed")}
              </span>
            </div>
          </div>
        ) : null}
      </div>
    </Section>
  );
}
