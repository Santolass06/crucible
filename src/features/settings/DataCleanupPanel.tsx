import { useState } from "react";
import { Badge } from "../../components/Badge";
import { Icon } from "../../components/Icon";
import { Section } from "../../components/Section";
import { formatBytes } from "../cve/model";
import { useI18n } from "../../i18n";
import type { MessageKey } from "../../i18n/en";
import type { SettingsLifecycle } from "./useSettingsLifecycle";

type DataCleanupPanelProps = {
  lifecycle: SettingsLifecycle;
};

const CATEGORY_LABEL_KEYS: Record<string, MessageKey> = {
  settings: "settings.cleanup.category.settings",
  database: "settings.cleanup.category.database",
  reports: "settings.cleanup.category.reports",
  wifi: "settings.cleanup.category.wifi",
  msf: "settings.cleanup.category.msf",
  labs: "settings.cleanup.category.labs",
  ble: "settings.cleanup.category.ble",
  geomac: "settings.cleanup.category.geomac",
  arsenal: "settings.cleanup.category.arsenal",
  cve: "settings.cleanup.category.cve",
  jobs: "settings.cleanup.category.jobs",
  other: "settings.cleanup.category.other",
};

export function DataCleanupPanel({ lifecycle }: DataCleanupPanelProps) {
  const { t } = useI18n();
  const [confirm, setConfirm] = useState("");
  const [acknowledged, setAcknowledged] = useState(false);
  const inventory = lifecycle.inventory;
  const nonzero = inventory?.categories.filter((category) => category.files > 0) ?? [];
  const canDelete = confirm.trim() === "DELETE" && acknowledged && !lifecycle.cleanupBusy;

  return (
    <Section
      title={t("settings.cleanup.title")}
      description={t("settings.cleanup.description")}
      actions={
        <button
          type="button"
          className="btn btn-sm"
          disabled={lifecycle.inventoryLoading}
          onClick={() => {
            void lifecycle.refreshInventory();
          }}
        >
          <Icon name="refresh" size={14} />
          {t("settings.cleanup.refresh")}
        </button>
      }
    >
      <div className="settings-rows">
        {lifecycle.inventoryLoading && !inventory ? (
          <p className="muted-note" role="status">
            {t("settings.cleanup.loading")}
          </p>
        ) : null}
        {lifecycle.inventoryError ? (
          <div className="inline-warning" role="alert">
            <Icon name="triangle-alert" size={16} />
            <span>{lifecycle.inventoryError}</span>
          </div>
        ) : null}
        {inventory ? (
          <>
            <div className="setting-row">
              <div className="setting-copy">
                <strong>{t("settings.cleanup.inventory")}</strong>
                <p>
                  {t("settings.cleanup.total", {
                    files: inventory.totalFiles,
                    bytes: formatBytes(inventory.totalBytes),
                    categories: nonzero.length,
                  })}
                </p>
                <p>
                  {t("settings.cleanup.counts", {
                    projects: inventory.counts.projects,
                    jobs: inventory.counts.jobs,
                    audits: inventory.counts.audits,
                    cveRuns: inventory.counts.cveRuns,
                  })}
                </p>
                <p>
                  {t("settings.cleanup.countsValue2", {
                    labs: inventory.counts.labSessions,
                    packages: inventory.counts.labPackages,
                    ble: inventory.counts.bleDevices,
                    geomac: inventory.counts.geomacPins,
                  })}
                </p>
              </div>
              <div className="setting-control">
                <div className="path-list">
                  <div>
                    <span>{t("settings.data.settingsLabel")}</span>
                    <code>{inventory.configDir}</code>
                  </div>
                  <div>
                    <span>{t("settings.data.dataLabel")}</span>
                    <code>{inventory.dataDir}</code>
                  </div>
                  <div>
                    <span>{t("settings.cleanup.stateLabel")}</span>
                    <code>{inventory.stateDir}</code>
                  </div>
                </div>
              </div>
            </div>

            <div className="setting-row is-stacked">
              <div className="cleanup-categories">
                {nonzero.map((category) => (
                  <div key={category.id} className="cleanup-category">
                    <span>{t(CATEGORY_LABEL_KEYS[category.id] ?? "settings.cleanup.category.other")}</span>
                    <Badge tone="neutral">
                      {t("settings.cleanup.categoryMeta", {
                        files: category.files,
                        bytes: formatBytes(category.bytes),
                      })}
                    </Badge>
                  </div>
                ))}
              </div>
            </div>
          </>
        ) : null}

        <div className="setting-row is-stacked">
          <div className="inline-warning" role="note">
            <Icon name="octagon-alert" size={16} />
            <span>{t("settings.cleanup.warning")}</span>
          </div>
        </div>

        <div className="setting-row is-stacked">
          <label className="field-label" htmlFor="cleanup-confirm">
            {t("settings.cleanup.confirmLabel")}
          </label>
          <input
            id="cleanup-confirm"
            className="input cleanup-confirm-input"
            type="text"
            value={confirm}
            placeholder={t("settings.cleanup.confirmPlaceholder")}
            autoComplete="off"
            spellCheck={false}
            onChange={(event) => setConfirm(event.target.value)}
          />
          <label className="lab-check">
            <input
              type="checkbox"
              checked={acknowledged}
              onChange={(event) => setAcknowledged(event.target.checked)}
            />
            {t("settings.cleanup.ack")}
          </label>
          <div className="update-card-actions">
            <button
              type="button"
              className="btn btn-danger"
              disabled={!canDelete}
              onClick={() => {
                void lifecycle.deleteAllData(confirm);
              }}
            >
              <Icon name="octagon-alert" size={14} />
              {lifecycle.cleanupBusy ? t("settings.cleanup.deleting") : t("settings.cleanup.delete")}
            </button>
          </div>
        </div>

        {lifecycle.cleanupError ? (
          <div className="inline-warning" role="alert">
            <Icon name="triangle-alert" size={16} />
            <span>{t("settings.cleanup.error", { error: lifecycle.cleanupError })}</span>
          </div>
        ) : null}

        {lifecycle.cleanupNotice ? (
          <div className="inline-notice" role="status">
            <Icon name="circle-check" size={16} />
            <span>
              {t("settings.cleanup.notice", {
                files: lifecycle.cleanupNotice.removedFiles,
                bytes: formatBytes(lifecycle.cleanupNotice.removedBytes),
                rows: lifecycle.cleanupNotice.rowsCleared,
              })}
            </span>
          </div>
        ) : null}
      </div>
    </Section>
  );
}
