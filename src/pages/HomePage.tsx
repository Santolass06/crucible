import type {
  Adapter,
  AppInfo,
  DoctorReport,
  JobRecord,
  JobStatus,
  Settings,
  ToolReport,
} from "../platform/api";
import type { Tone } from "../components/Badge";
import { Badge } from "../components/Badge";
import { EmptyState } from "../components/EmptyState";
import { Icon, type IconName } from "../components/Icon";
import type { Destination } from "../components/navigation";
import { PageHeader } from "../components/PageHeader";
import {
  SAFETY_DESCRIPTION_KEYS,
  SAFETY_ICONS,
  SAFETY_LABEL_KEYS,
  SAFETY_NEVER_GATE_KEYS,
} from "../components/safety";
import { Section } from "../components/Section";
import { StatusCard } from "../components/StatusCard";
import { ToolTable } from "../components/ToolTable";
import { useI18n, type Language, type Translate } from "../i18n";
import type { MessageKey } from "../i18n/en";

type HomePageProps = {
  info: AppInfo;
  settings: Settings;
  tools: ToolReport[];
  adapters: Adapter[];
  report: DoctorReport | null;
  jobs: JobRecord[];
  refreshing: boolean;
  onRefresh: () => void;
  onNavigate: (destination: Destination) => void;
  onOpenPalette: () => void;
  onOpenNmap: () => void;
  onOpenTerminal: () => void;
  onOpenJob: (jobId: string) => void;
};

const JOB_STATUS: Record<JobStatus, { key: MessageKey; tone: Tone; icon: IconName }> = {
  running: { key: "home.job.running", tone: "info", icon: "activity" },
  exited: { key: "home.job.exited", tone: "safe", icon: "circle-check" },
  cancelled: { key: "home.job.cancelled", tone: "neutral", icon: "x" },
  failed: { key: "home.job.failed", tone: "danger", icon: "octagon-alert" },
};

const MINUTE_MS = 60_000;
const HOUR_MS = 3_600_000;
const DAY_MS = 86_400_000;
const WEEK_MS = 604_800_000;

function localeFor(language: Language): string {
  return language === "pt-PT" ? "pt-PT" : "en";
}

function formatAbsoluteTime(timestamp: number, language: Language): string {
  return new Intl.DateTimeFormat(localeFor(language), {
    year: "numeric",
    month: "short",
    day: "2-digit",
    hour: "2-digit",
    minute: "2-digit",
  }).format(new Date(timestamp));
}

function formatJobTime(timestamp: number, now: number, language: Language): string {
  const delta = timestamp - now;
  const magnitude = Math.abs(delta);
  const relative = new Intl.RelativeTimeFormat(localeFor(language), { numeric: "auto" });
  if (magnitude < MINUTE_MS) return relative.format(Math.round(delta / 1000), "second");
  if (magnitude < HOUR_MS) return relative.format(Math.round(delta / MINUTE_MS), "minute");
  if (magnitude < DAY_MS) return relative.format(Math.round(delta / HOUR_MS), "hour");
  if (magnitude < WEEK_MS) return relative.format(Math.round(delta / DAY_MS), "day");
  return formatAbsoluteTime(timestamp, language);
}

function summarizeArgs(args: string[], t: Translate): string {
  const joined = args.join(" ").trim();
  if (!joined) return t("home.recent.noArgs");
  return joined.length > 56 ? `${joined.slice(0, 55)}…` : joined;
}

function jobIcon(tool: string): IconName {
  return tool.toLowerCase().includes("nmap") ? "network" : "terminal";
}

function exitLabel(exitCode: number | null, t: Translate): string {
  return exitCode === null ? t("home.job.exitUnknown") : t("home.job.exit", { code: exitCode });
}

function jobStatus(status: JobStatus, exitCode: number | null) {
  const spec = JOB_STATUS[status];
  if (status === "exited" && exitCode !== null && exitCode !== 0) {
    return { key: spec.key, tone: "warn" as Tone, icon: "triangle-alert" as IconName };
  }
  return spec;
}

function requiredMissingLabel(count: number, t: Translate): string {
  return count === 1
    ? t("home.next.missingToolsOne")
    : t("home.next.missingTools", { count });
}

function jobCountLabel(count: number, t: Translate): string {
  return count === 1 ? t("home.recent.badgeOne") : t("home.recent.badge", { count });
}

function yesNoBadge(value: boolean, t: Translate, readyKey: MessageKey, missingKey: MessageKey) {
  return (
    <Badge tone={value ? "safe" : "warn"} icon={value ? "check" : "x"}>
      {t(value ? readyKey : missingKey)}
    </Badge>
  );
}

export function HomePage({
  info,
  settings,
  tools,
  adapters,
  report,
  jobs,
  refreshing,
  onRefresh,
  onNavigate,
  onOpenPalette,
  onOpenNmap,
  onOpenTerminal,
  onOpenJob,
}: HomePageProps) {
  const { t, language } = useI18n();
  const installed = tools.filter((tool) => tool.installed).length;
  const requiredMissing = tools.filter((tool) => tool.required && !tool.installed);
  const optionalMissing = tools.filter((tool) => !tool.required && !tool.installed);
  const externalAdapters = adapters.filter((adapter) => !adapter.internal);
  const internalAdapters = adapters.filter((adapter) => adapter.internal);
  const helperReady = report?.helper ?? false;
  const disk = report?.disk_free_gb ?? null;
  const mode = settings.safety_mode;
  const safetyIcon = SAFETY_ICONS[mode];
  const toolsTone: Tone = requiredMissing.length > 0 ? "danger" : tools.length > 0 ? "safe" : "neutral";
  const adapterTone: Tone = externalAdapters.length > 0 ? "info" : "warn";
  const helperTone: Tone = report ? (helperReady ? "safe" : "warn") : "neutral";
  const diskTone: Tone = disk === null ? "neutral" : disk < 10 ? "danger" : disk < 25 ? "warn" : "safe";
  const recentJobs = [...jobs].sort((left, right) => right.startedAt - left.startedAt).slice(0, 5);
  const now = Date.now();

  const nextAction =
    requiredMissing.length > 0
      ? {
          tone: "danger" as Tone,
          title: requiredMissingLabel(requiredMissing.length, t),
          detail: t("home.next.resolveToolchain"),
          label: t("home.next.openToolbox"),
          run: () => onNavigate("toolbox" as Destination),
        }
      : !report
        ? {
            tone: "warn" as Tone,
            title: t("home.next.doctorNotRun"),
            detail: t("home.next.doctorDetail"),
            label: t("home.next.runDoctor"),
            run: onRefresh,
          }
        : externalAdapters.length === 0
          ? {
              tone: "warn" as Tone,
              title: t("home.next.noExternal"),
              detail: t("home.next.noExternalDetail"),
              label: t("home.next.openToolbox"),
              run: () => onNavigate("toolbox" as Destination),
            }
          : {
              tone: "accent" as Tone,
              title: t("home.next.ready"),
              detail: t("home.next.readyDetail"),
              label: t("home.next.openLab"),
              run: () => onNavigate("lab" as Destination),
            };

  return (
    <div className="page">
      <PageHeader
        eyebrow={t("home.eyebrow")}
        title={t("home.title")}
        description={t("home.description")}
        actions={
          <>
            <button type="button" className="btn" onClick={onOpenPalette}>
              <Icon name="command" size={14} />
              {t("home.commandPalette")}
            </button>
            <button type="button" className="btn btn-primary" onClick={onRefresh} disabled={refreshing}>
              <Icon name="refresh" size={14} />
              {refreshing ? t("home.runningDoctor") : t("home.runDoctor")}
            </button>
          </>
        }
      />

      <div className={`next-action tone-${nextAction.tone}`}>
        <Icon name="arrow-right" size={16} />
        <div className="next-action-copy">
          <strong>{nextAction.title}</strong>
          <span>{nextAction.detail}</span>
        </div>
        <button type="button" className="btn btn-sm" onClick={nextAction.run}>
          {nextAction.label}
        </button>
      </div>

      <div className="status-grid">
        <StatusCard
          label={t("home.status.tools")}
          icon="toolbox"
          tone={toolsTone}
          value={`${installed}/${tools.length}`}
          detail={
            tools.length === 0
              ? t("home.status.toolsUnavailable")
              : requiredMissing.length > 0
                ? t("home.status.requiredMissing", { count: requiredMissing.length })
                : t("home.status.allRequired")
          }
        />
        <StatusCard
          label={t("home.status.adapters")}
          icon="wifi"
          tone={adapterTone}
          value={adapters.length}
          detail={t("home.status.adaptersDetail", {
            external: externalAdapters.length,
            internal: internalAdapters.length,
          })}
        />
        <StatusCard
          label={t("home.status.helper")}
          icon="key"
          tone={helperTone}
          value={
            report
              ? helperReady
                ? t("home.status.helperReady")
                : t("home.status.helperMissing")
              : t("home.status.unknown")
          }
          detail={t("home.status.helperDetail")}
        />
        <StatusCard
          label={t("home.status.disk")}
          icon="hard-drive"
          tone={diskTone}
          value={disk === null ? "—" : `${disk.toFixed(1)} ${t("home.status.unitGb")}`}
          detail={t("home.status.diskDetail")}
        />
      </div>

      <div className="home-grid">
        <Section
          title={t("home.recent.title")}
          description={t("home.recent.description")}
          actions={
            <Badge tone={jobs.length > 0 ? "info" : "neutral"}>{jobCountLabel(jobs.length, t)}</Badge>
          }
        >
          {recentJobs.length === 0 ? (
            <EmptyState
              icon="activity"
              title={t("home.recent.emptyTitle")}
              description={t("home.recent.emptyDescription")}
              action={
                <button type="button" className="btn btn-sm" onClick={onOpenNmap}>
                  <Icon name="network" size={14} />
                  {t("home.recent.openNmap")}
                </button>
              }
            />
          ) : (
            <div className="pilot-list">
              {recentJobs.map((job) => {
                const status = jobStatus(job.status, job.exitCode);
                const args = summarizeArgs(job.args, t);
                return (
                  <button
                    key={job.id}
                    type="button"
                    className="pilot-row menu-item"
                    aria-label={t("home.recent.openJob", { tool: job.tool, args })}
                    onClick={() => onOpenJob(job.id)}
                  >
                    <Icon name={jobIcon(job.tool)} size={18} />
                    <span className="pilot-copy">
                      <strong>
                        {job.tool}
                        <span className="mono"> {args}</span>
                      </strong>
                      <span>
                        <time
                          dateTime={new Date(job.startedAt).toISOString()}
                          title={formatAbsoluteTime(job.startedAt, language)}
                        >
                          {formatJobTime(job.startedAt, now, language)}
                        </time>
                        {" · "}
                        <span className="mono">{exitLabel(job.exitCode, t)}</span>
                      </span>
                    </span>
                    <Badge tone={status.tone} icon={status.icon}>
                      {t(status.key)}
                    </Badge>
                    <Icon name="arrow-right" size={14} />
                  </button>
                );
              })}
            </div>
          )}
        </Section>

        <Section
          title={t("home.quick.title")}
          description={t("home.quick.description")}
        >
          <div className="pilot-list">
            <button
              type="button"
              className="pilot-row menu-item"
              aria-label={t("palette.openTerminal")}
              onClick={onOpenTerminal}
            >
              <Icon name="terminal" size={18} />
              <span className="pilot-copy">
                <strong>{t("home.quick.terminal")}</strong>
                <span>{t("home.quick.terminalDetail")}</span>
              </span>
              <Icon name="arrow-right" size={14} />
            </button>
            <button
              type="button"
              className="pilot-row menu-item"
              aria-label={t("palette.openNmap")}
              onClick={onOpenNmap}
            >
              <Icon name="network" size={18} />
              <span className="pilot-copy">
                <strong>{t("home.quick.nmap")}</strong>
                <span>{t("home.quick.nmapDetail")}</span>
              </span>
              <Icon name="arrow-right" size={14} />
            </button>
          </div>
        </Section>
      </div>

      <div className="home-grid">
        <Section
          title={t("home.doctor.title")}
          description={t("home.doctor.description", { os: info.os, arch: info.arch })}
          actions={
            <button type="button" className="btn btn-sm" onClick={onRefresh} disabled={refreshing}>
              <Icon name="refresh" size={14} />
              {refreshing ? t("home.doctor.checking") : t("home.doctor.rerun")}
            </button>
          }
        >
          {!report ? (
            <EmptyState
              icon="activity"
              title={t("home.doctor.noReportTitle")}
              description={t("home.doctor.noReportDescription")}
              action={
                <button type="button" className="btn btn-sm" onClick={onRefresh}>
                  {t("home.next.runDoctor")}
                </button>
              }
            />
          ) : (
            <div className="doctor-body">
              {report.stale_netns ? (
                <div className="inline-warning" role="alert">
                  <Icon name="triangle-alert" size={16} />
                  <span>{t("home.doctor.staleNamespace")}</span>
                </div>
              ) : null}

              <div className="doctor-facts">
                <div className="doctor-fact">
                  <span>{t("home.doctor.helper")}</span>
                  {yesNoBadge(report.helper, t, "home.doctor.ready", "home.doctor.missing")}
                </div>
                <div className="doctor-fact">
                  <span>{t("home.doctor.polkitPolicy")}</span>
                  {yesNoBadge(
                    report.setup.polkit_policy,
                    t,
                    "home.doctor.installed",
                    "home.doctor.notInstalled",
                  )}
                </div>
                <div className="doctor-fact">
                  <span>{t("home.doctor.polkitAgent")}</span>
                  {yesNoBadge(
                    report.setup.polkit_agent,
                    t,
                    "home.doctor.running",
                    "home.doctor.notRunning",
                  )}
                </div>
                <div className="doctor-fact">
                  <span>{t("home.doctor.sudoRule")}</span>
                  <Badge
                    tone={report.setup.sudo_rule === true ? "safe" : report.setup.sudo_rule === false ? "neutral" : "neutral"}
                    icon={report.setup.sudo_rule === true ? "check" : "info"}
                  >
                    {report.setup.sudo_rule === true
                      ? t("home.doctor.sudoActive")
                      : report.setup.sudo_rule === false
                        ? t("home.doctor.sudoAbsent")
                        : t("home.doctor.sudoUnknown")}
                  </Badge>
                </div>
                <div className="doctor-fact">
                  <span>{t("home.doctor.diskFree")}</span>
                  <strong className="mono">{report.disk_free_gb.toFixed(1)} GB</strong>
                </div>
                <div className="doctor-fact">
                  <span>{t("home.doctor.staleNamespaceLabel")}</span>
                  <Badge
                    tone={report.stale_netns ? "danger" : "safe"}
                    icon={report.stale_netns ? "x" : "check"}
                  >
                    {report.stale_netns ? t("home.doctor.found") : t("home.doctor.none")}
                  </Badge>
                </div>
              </div>

              {!report.helper || !report.setup.polkit_policy || !report.setup.polkit_agent ? (
                <div className="doctor-block setup-remediation">
                  <div className="doctor-block-head">
                    <h3>{t("home.doctor.remediationTitle")}</h3>
                  </div>
                  <ul className="note-list">
                    {!report.helper ? <li>{t("home.doctor.remediationPackage")}</li> : null}
                    {!report.setup.polkit_policy ? <li>{t("home.doctor.remediationPackage")}</li> : null}
                    {!report.setup.polkit_agent ? <li>{t("home.doctor.remediationPolkit")}</li> : null}
                    {!report.setup.polkit_agent && report.setup.sudo_rule !== true ? (
                      <li>{t("home.doctor.remediationSudo")}</li>
                    ) : null}
                    <li>{t("home.doctor.docsHint")}</li>
                  </ul>
                </div>
              ) : null}

              {report.notes.length > 0 ? (
                <ul className="note-list">
                  {report.notes.map((note, index) => (
                    <li key={`${index}-${note}`}>{note}</li>
                  ))}
                </ul>
              ) : null}

              <div className="doctor-block">
                <div className="doctor-block-head">
                  <h3>{t("home.doctor.requiredTools")}</h3>
                  <span className="mono">
                    {t("home.doctor.missingCount", { count: requiredMissing.length })}
                  </span>
                </div>
                <ToolTable
                  tools={tools.filter((tool) => tool.required)}
                  emptyLabel={t("home.doctor.noRequiredTools")}
                />
              </div>

              {optionalMissing.length > 0 ? (
                <div className="doctor-block">
                  <div className="doctor-block-head">
                    <h3>{t("home.doctor.optionalMissing")}</h3>
                    <span className="mono">{optionalMissing.length}</span>
                  </div>
                  <div className="chip-row">
                    {optionalMissing.map((tool) => (
                      <Badge key={tool.id} tone="neutral">
                        {tool.id}
                      </Badge>
                    ))}
                  </div>
                </div>
              ) : null}

              <div className="doctor-block">
                <div className="doctor-block-head">
                  <h3>{t("home.doctor.adapterInventory")}</h3>
                  <span className="mono">{adapters.length}</span>
                </div>
                {adapters.length === 0 ? (
                  <p className="muted-note">{t("home.doctor.noAdapters")}</p>
                ) : (
                  <ul className="adapter-list">
                    {adapters.map((adapter) => (
                      <li key={adapter.name}>
                        <div className="adapter-identity">
                          <Icon name={adapter.internal ? "radio" : "wifi"} size={16} />
                          <div>
                            <strong className="mono">{adapter.name}</strong>
                            <span>
                              {adapter.driver} · {adapter.bus}
                            </span>
                          </div>
                        </div>
                        <div className="adapter-meta">
                          <Badge tone={adapter.internal ? "neutral" : "info"}>
                            {adapter.internal ? t("home.doctor.internal") : t("home.doctor.external")}
                          </Badge>
                          <span className="mono adapter-modes">{adapter.modes.join(" · ")}</span>
                        </div>
                      </li>
                    ))}
                  </ul>
                )}
              </div>
            </div>
          )}
        </Section>

        <Section
          title={t("home.safety.title")}
          description={t("home.safety.description")}
          actions={
            <Badge tone={mode === "safe" ? "safe" : mode === "intrusive" ? "warn" : "danger"} icon={safetyIcon}>
              {t(SAFETY_LABEL_KEYS[mode])}
            </Badge>
          }
        >
          <div className={`safety-summary safety-summary-${mode}`}>
            <div className="safety-summary-head">
              <Icon name={safetyIcon} size={20} />
              <div>
                <strong>{t(SAFETY_LABEL_KEYS[mode])}</strong>
                <p>{t(SAFETY_DESCRIPTION_KEYS[mode])}</p>
              </div>
            </div>
            <p className="safety-summary-scope">{t("safety.scope")}</p>
            <div className="safety-split">
              <div>
                <h3>{t("home.safety.gates")}</h3>
                <p>{t("home.safety.gatesDetail")}</p>
              </div>
              <div>
                <h3>{t("home.safety.doesNotGate")}</h3>
                <ul>
                  {SAFETY_NEVER_GATE_KEYS.map((key) => (
                    <li key={key}>{t(key)}</li>
                  ))}
                </ul>
              </div>
            </div>
            <div className="button-row">
              <button type="button" className="btn btn-sm" onClick={() => onNavigate("settings")}>
                {t("home.safety.openSettings")}
              </button>
              <button type="button" className="btn btn-ghost btn-sm" onClick={onOpenPalette}>
                {t("home.safety.switchPalette")}
              </button>
            </div>
          </div>
        </Section>
      </div>
    </div>
  );
}
