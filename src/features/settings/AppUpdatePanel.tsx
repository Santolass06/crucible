import { Badge } from "../../components/Badge";
import { Icon } from "../../components/Icon";
import { Section } from "../../components/Section";
import { formatBytes, shortDigest } from "../cve/model";
import { useI18n } from "../../i18n";
import type { SettingsLifecycle } from "./useSettingsLifecycle";

type AppUpdatePanelProps = {
  lifecycle: SettingsLifecycle;
};

export function AppUpdatePanel({ lifecycle }: AppUpdatePanelProps) {
  const { t } = useI18n();
  const update = lifecycle.appUpdate;
  const firstAsset = update?.assets[0];
  return (
    <Section
      title={t("settings.appUpdate.title")}
      description={t("settings.appUpdate.description")}
      actions={
        <button
          type="button"
          className="btn btn-primary"
          disabled={lifecycle.appUpdateChecking}
          onClick={() => {
            void lifecycle.checkAppUpdate();
          }}
        >
          <Icon name="refresh" size={14} />
          {lifecycle.appUpdateChecking ? t("settings.appUpdate.checking") : t("settings.appUpdate.check")}
        </button>
      }
    >
      <div className="settings-rows">
        <div className="setting-row is-stacked">
          <p className="muted-note">
            {t("settings.appUpdate.pinnedKey", {
              fingerprint: lifecycle.signer?.fingerprint ?? "—",
            })}
          </p>
        </div>

        {lifecycle.appUpdateError ? (
          <div className="inline-warning" role="alert">
            <Icon name="triangle-alert" size={16} />
            <span>{t("settings.appUpdate.error", { error: lifecycle.appUpdateError })}</span>
          </div>
        ) : null}

        {update ? (
          <div className="update-card" aria-label={t("settings.appUpdate.latest")}>
            <header className="update-card-head">
              <strong>
                {t("settings.appUpdate.latest")}: {update.latestVersion}
              </strong>
              <Badge tone={update.newer ? "warn" : "safe"} icon={update.newer ? "triangle-alert" : "check"}>
                {update.newer ? t("settings.appUpdate.available") : t("settings.appUpdate.upToDate")}
              </Badge>
            </header>
            <dl className="kv-list">
              <div>
                <dt>{t("settings.appUpdate.current")}</dt>
                <dd>{update.currentVersion}</dd>
              </div>
              <div>
                <dt>{t("settings.appUpdate.published", { date: update.publishedAt })}</dt>
                <dd>
                  {t("settings.appUpdate.manifest", {
                    digest: shortDigest(update.manifestSha256, 16),
                    fingerprint: update.signerFingerprint,
                  })}
                </dd>
              </div>
            </dl>
            <div>
              <p className="setting-hint">{t("settings.appUpdate.notes")}</p>
              <pre className="settings-pre">{update.notes}</pre>
            </div>
            <div>
              <p className="setting-hint">{t("settings.appUpdate.assets")}</p>
              <ul className="settings-assets">
                {update.assets.map((asset) => (
                  <li key={asset.name}>
                    <strong>{asset.name}</strong>
                    <span>
                      {formatBytes(asset.sizeBytes)} · {t("settings.appUpdate.assetMeta", { size: asset.sizeBytes })}
                    </span>
                    <code>SHA-256 {asset.sha256}</code>
                    {update.newer ? <code>sudo pacman -U {asset.url}</code> : null}
                  </li>
                ))}
              </ul>
            </div>
            {update.newer && firstAsset ? (
              <p className="inline-notice" role="note">
                <Icon name="info" size={16} />
                <span>{t("settings.appUpdate.installHint")}</span>
              </p>
            ) : null}
          </div>
        ) : null}
      </div>
    </Section>
  );
}
