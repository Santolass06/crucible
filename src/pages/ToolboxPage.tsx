import type { Adapter, ToolReport } from "../platform/api";
import { Badge } from "../components/Badge";
import { Icon, type IconName } from "../components/Icon";
import type { Destination } from "../components/navigation";
import { PageHeader } from "../components/PageHeader";
import { Section } from "../components/Section";
import { ToolTable } from "../components/ToolTable";
import { useI18n } from "../i18n";
import type { MessageKey } from "../i18n/en";

type ToolboxPageProps = {
  tools: ToolReport[];
  adapters: Adapter[];
  refreshing: boolean;
  onRefresh: () => void;
  onNavigate: (destination: Destination) => void;
  onOpenModule: (
    module:
      | "terminal"
      | "nmap"
      | "lan"
      | "nuclei"
      | "arsenal"
      | "cve"
      | "audit"
      | "wifi"
      | "hydra"
      | "cameradar"
      | "reports"
      | "msf"
      | "ble"
      | "geomac",
  ) => void;
};

type WorkbenchModule =
  | "terminal"
  | "nmap"
  | "lan"
  | "nuclei"
  | "arsenal"
  | "cve"
  | "audit"
  | "wifi"
  | "hydra"
  | "cameradar"
  | "reports"
  | "msf"
  | "ble"
  | "geomac";

type ModuleCard = {
  nameKey: MessageKey;
  descriptionKey: MessageKey;
  milestone: string;
  icon: IconName;
  open: WorkbenchModule | null;
};

const MODULES: ModuleCard[] = [
  {
    nameKey: "toolbox.modules.terminal.name",
    descriptionKey: "toolbox.modules.terminal.description",
    milestone: "M1",
    icon: "terminal",
    open: "terminal",
  },
  {
    nameKey: "toolbox.modules.nmap.name",
    descriptionKey: "toolbox.modules.nmap.description",
    milestone: "M1",
    icon: "network",
    open: "nmap",
  },
  {
    nameKey: "toolbox.modules.lan.name",
    descriptionKey: "toolbox.modules.lan.description",
    milestone: "M2",
    icon: "network",
    open: "lan",
  },
  {
    nameKey: "toolbox.modules.nuclei.name",
    descriptionKey: "toolbox.modules.nuclei.description",
    milestone: "M2",
    icon: "search",
    open: "nuclei",
  },
  {
    nameKey: "toolbox.modules.arsenal.name",
    descriptionKey: "toolbox.modules.arsenal.description",
    milestone: "M4A",
    icon: "folder",
    open: "arsenal",
  },
  {
    nameKey: "toolbox.modules.cve.name",
    descriptionKey: "toolbox.modules.cve.description",
    milestone: "M2",
    icon: "shield",
    open: "cve",
  },
  {
    nameKey: "toolbox.modules.audit.name",
    descriptionKey: "toolbox.modules.audit.description",
    milestone: "M2.5",
    icon: "home",
    open: "audit",
  },
  {
    nameKey: "toolbox.modules.wifi.name",
    descriptionKey: "toolbox.modules.wifi.description",
    milestone: "M3",
    icon: "wifi",
    open: "wifi",
  },
  {
    nameKey: "toolbox.modules.hydra.name",
    descriptionKey: "toolbox.modules.hydra.description",
    milestone: "M4A",
    icon: "key",
    open: "hydra",
  },
  {
    nameKey: "toolbox.modules.cameradar.name",
    descriptionKey: "toolbox.modules.cameradar.description",
    milestone: "M4A",
    icon: "search",
    open: "cameradar",
  },
  {
    nameKey: "toolbox.modules.reports.name",
    descriptionKey: "toolbox.modules.reports.description",
    milestone: "M4A",
    icon: "hard-drive",
    open: "reports",
  },
  {
    nameKey: "toolbox.modules.ble.name",
    descriptionKey: "toolbox.modules.ble.description",
    milestone: "M5",
    icon: "bluetooth",
    open: "ble",
  },
  {
    nameKey: "toolbox.modules.geomac.name",
    descriptionKey: "toolbox.modules.geomac.description",
    milestone: "M5",
    icon: "map",
    open: "geomac",
  },
  {
    nameKey: "toolbox.modules.msf.name",
    descriptionKey: "toolbox.modules.msf.description",
    milestone: "M4",
    icon: "terminal",
    open: "msf",
  },
];

export function ToolboxPage({
  tools,
  adapters,
  refreshing,
  onRefresh,
  onNavigate,
  onOpenModule,
}: ToolboxPageProps) {
  const { t } = useI18n();
  const installed = tools.filter((tool) => tool.installed).length;
  const requiredMissing = tools.filter((tool) => tool.required && !tool.installed).length;
  const external = adapters.filter((adapter) => !adapter.internal).length;
  const toolsTone = requiredMissing > 0 ? "danger" : tools.length > 0 && installed === tools.length ? "safe" : "neutral";
  const availableModules = MODULES.filter((module) => module.open !== null).length;

  return (
    <div className="page">
      <PageHeader
        eyebrow={t("toolbox.eyebrow")}
        title={t("toolbox.title")}
        description={t("toolbox.description")}
        actions={
          <>
            <button type="button" className="btn" onClick={() => onNavigate("home")}>
              <Icon name="activity" size={14} />
              {t("toolbox.doctorSummary")}
            </button>
            <button type="button" className="btn btn-primary" onClick={onRefresh} disabled={refreshing}>
              <Icon name="refresh" size={14} />
              {refreshing ? t("toolbox.detecting") : t("toolbox.refresh")}
            </button>
          </>
        }
      />

      <Section
        title={t("toolbox.registered.title")}
        description={t("toolbox.registered.description")}
        actions={
          <Badge tone={toolsTone}>
            {t("toolbox.registered.ready", { installed, total: tools.length })}
          </Badge>
        }
      >
        <ToolTable tools={tools} emptyLabel={t("toolbox.registered.empty")} />
        <p className="muted-note section-note">{t("toolbox.registered.note")}</p>
      </Section>

      <Section
        title={t("toolbox.adapters.title")}
        description={t("toolbox.adapters.description")}
        actions={
          <Badge tone={external > 0 ? "info" : "warn"}>
            {external > 0
              ? t("toolbox.adapters.external", { count: external })
              : t("toolbox.adapters.noExternal")}
          </Badge>
        }
      >
        {adapters.length === 0 ? (
          <div className="table-empty">
            <Icon name="wifi" size={20} />
            <span>{t("toolbox.adapters.empty")}</span>
          </div>
        ) : (
          <div className="table-wrap">
            <table className="data-table">
              <thead>
                <tr>
                  <th scope="col">{t("toolbox.adapters.interface")}</th>
                  <th scope="col">{t("toolbox.adapters.driver")}</th>
                  <th scope="col">{t("toolbox.adapters.bus")}</th>
                  <th scope="col">{t("toolbox.adapters.role")}</th>
                  <th scope="col">{t("toolbox.adapters.modes")}</th>
                </tr>
              </thead>
              <tbody>
                {adapters.map((adapter) => (
                  <tr key={adapter.name}>
                    <td className="mono">{adapter.name}</td>
                    <td className="mono">{adapter.driver}</td>
                    <td className="mono">{adapter.bus}</td>
                    <td>
                      <Badge tone={adapter.internal ? "neutral" : "info"}>
                        {adapter.internal
                          ? t("toolbox.adapters.internal")
                          : t("toolbox.adapters.externalRole")}
                      </Badge>
                    </td>
                    <td className="mono cell-wrap">{adapter.modes.join(" · ")}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
        <p className="muted-note section-note">{t("toolbox.adapters.note")}</p>
      </Section>

      <Section
        title={t("toolbox.modules.title")}
        description={t("toolbox.modules.description")}
        actions={<Badge tone="accent">{t("toolbox.modules.available", { count: availableModules })}</Badge>}
      >
        <div className="module-grid">
          {MODULES.map((module) => {
            const open = module.open;
            const name = t(module.nameKey);
            return (
              <article className="module-card" key={module.nameKey}>
                <header>
                  <Icon name={module.icon} size={18} />
                  <h3>{name}</h3>
                  <Badge tone={open ? "accent" : "neutral"}>{module.milestone}</Badge>
                </header>
                <p>{t(module.descriptionKey)}</p>
                <footer>
                  {open ? (
                    <button
                      type="button"
                      className="btn btn-sm"
                      aria-label={t("toolbox.modules.openAria", { name })}
                      onClick={() => onOpenModule(open)}
                    >
                      {t("toolbox.modules.open")}
                      <Icon name="arrow-right" size={13} />
                    </button>
                  ) : (
                    <span>{t("toolbox.modules.notInBuild")}</span>
                  )}
                </footer>
              </article>
            );
          })}
        </div>
      </Section>
    </div>
  );
}
