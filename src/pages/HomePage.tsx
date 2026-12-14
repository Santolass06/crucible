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
  SAFETY_DESCRIPTIONS,
  SAFETY_ICONS,
  SAFETY_LABELS,
  SAFETY_NEVER_GATES,
  SAFETY_SCOPE,
  SAFETY_TONES,
} from "../components/safety";
import { Section } from "../components/Section";
import { StatusCard } from "../components/StatusCard";
import { ToolTable } from "../components/ToolTable";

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

const JOB_STATUS: Record<JobStatus, { label: string; tone: Tone; icon: IconName }> = {
  running: { label: "Running", tone: "info", icon: "activity" },
  exited: { label: "Exited", tone: "safe", icon: "circle-check" },
  cancelled: { label: "Cancelled", tone: "neutral", icon: "x" },
  failed: { label: "Failed", tone: "danger", icon: "octagon-alert" },
};

const ABSOLUTE_TIME_FORMAT = new Intl.DateTimeFormat(undefined, {
  year: "numeric",
  month: "short",
  day: "2-digit",
  hour: "2-digit",
  minute: "2-digit",
});

const RELATIVE_TIME_FORMAT = new Intl.RelativeTimeFormat(undefined, { numeric: "auto" });

const MINUTE_MS = 60_000;
const HOUR_MS = 3_600_000;
const DAY_MS = 86_400_000;
const WEEK_MS = 604_800_000;

function plural(count: number, word: string): string {
  return `${count} ${word}${count === 1 ? "" : "s"}`;
}

function formatAbsoluteTime(timestamp: number): string {
  return ABSOLUTE_TIME_FORMAT.format(new Date(timestamp));
}

function formatJobTime(timestamp: number, now: number): string {
  const delta = timestamp - now;
  const magnitude = Math.abs(delta);
  if (magnitude < MINUTE_MS) return RELATIVE_TIME_FORMAT.format(Math.round(delta / 1000), "second");
  if (magnitude < HOUR_MS) return RELATIVE_TIME_FORMAT.format(Math.round(delta / MINUTE_MS), "minute");
  if (magnitude < DAY_MS) return RELATIVE_TIME_FORMAT.format(Math.round(delta / HOUR_MS), "hour");
  if (magnitude < WEEK_MS) return RELATIVE_TIME_FORMAT.format(Math.round(delta / DAY_MS), "day");
  return formatAbsoluteTime(timestamp);
}

function summarizeArgs(args: string[]): string {
  const joined = args.join(" ").trim();
  if (!joined) return "No arguments";
  return joined.length > 56 ? `${joined.slice(0, 55)}…` : joined;
}

function jobIcon(tool: string): IconName {
  return tool.toLowerCase().includes("nmap") ? "network" : "terminal";
}

function exitLabel(exitCode: number | null): string {
  return exitCode === null ? "exit —" : `exit ${exitCode}`;
}

function jobStatus(status: JobStatus, exitCode: number | null): { label: string; tone: Tone; icon: IconName } {
  const spec = JOB_STATUS[status];
  if (status === "exited" && exitCode !== null && exitCode !== 0) {
    return { label: spec.label, tone: "warn", icon: "triangle-alert" };
  }
  return spec;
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
          title: `${plural(requiredMissing.length, "required tool")} missing`,
          detail: "Resolve the toolchain before a run.",
          label: "Open Toolbox",
          run: () => onNavigate("toolbox" as Destination),
        }
      : !report
        ? {
            tone: "warn" as Tone,
            title: "Doctor has not run",
            detail: "Check the toolchain, helper, adapters, and disk.",
            label: "Run doctor",
            run: onRefresh,
          }
        : externalAdapters.length === 0
          ? {
              tone: "warn" as Tone,
              title: "No external adapter detected",
              detail: "Connect one to probe monitor mode and injection. The internal link stays untouched.",
              label: "Open Toolbox",
              run: () => onNavigate("toolbox" as Destination),
            }
          : {
              tone: "accent" as Tone,
              title: "Scratch is ready",
              detail: "Start with a read-only probe, or preview the lab catalog.",
              label: "Open Lab",
              run: () => onNavigate("lab" as Destination),
            };

  return (
    <div className="page">
      <PageHeader
        eyebrow="Authorized testing"
        title="Home"
        description="Status for the local workbench. Safety Mode gates normal-app CVE checks only; the lab and Metasploit remain separate surfaces."
        actions={
          <>
            <button type="button" className="btn" onClick={onOpenPalette}>
              <Icon name="command" size={14} />
              Command palette
            </button>
            <button type="button" className="btn btn-primary" onClick={onRefresh} disabled={refreshing}>
              <Icon name="refresh" size={14} />
              {refreshing ? "Running doctor…" : "Run doctor"}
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
          label="Tools ready"
          icon="toolbox"
          tone={toolsTone}
          value={`${installed}/${tools.length}`}
          detail={
            tools.length === 0
              ? "Tool registry unavailable"
              : requiredMissing.length > 0
                ? `${plural(requiredMissing.length, "required tool")} missing`
                : "All required tools ready"
          }
        />
        <StatusCard
          label="Adapters"
          icon="wifi"
          tone={adapterTone}
          value={adapters.length}
          detail={`${externalAdapters.length} external · ${internalAdapters.length} internal`}
        />
        <StatusCard
          label="Helper"
          icon="key"
          tone={helperTone}
          value={report ? (helperReady ? "Ready" : "Missing") : "Unknown"}
          detail="crucible-helper · pkexec"
        />
        <StatusCard
          label="Disk free"
          icon="hard-drive"
          tone={diskTone}
          value={disk === null ? "—" : `${disk.toFixed(1)} GB`}
          detail="Evidence and lab storage"
        />
      </div>

      <div className="home-grid">
        <Section
          title="Recent activity"
          description="The last five jobs from local history, newest first."
          actions={<Badge tone={jobs.length > 0 ? "info" : "neutral"}>{plural(jobs.length, "job")}</Badge>}
        >
          {recentJobs.length === 0 ? (
            <EmptyState
              icon="activity"
              title="No jobs yet"
              description="Nmap runs and terminal jobs appear here after a run. Start with a validated Nmap profile."
              action={
                <button type="button" className="btn btn-sm" onClick={onOpenNmap}>
                  <Icon name="network" size={14} />
                  Open Nmap
                </button>
              }
            />
          ) : (
            <div className="pilot-list">
              {recentJobs.map((job) => {
                const status = jobStatus(job.status, job.exitCode);
                return (
                  <button
                    key={job.id}
                    type="button"
                    className="pilot-row menu-item"
                    aria-label={`Open ${job.tool} job ${summarizeArgs(job.args)}`}
                    onClick={() => onOpenJob(job.id)}
                  >
                    <Icon name={jobIcon(job.tool)} size={18} />
                    <span className="pilot-copy">
                      <strong>
                        {job.tool}
                        <span className="mono"> {summarizeArgs(job.args)}</span>
                      </strong>
                      <span>
                        <time
                          dateTime={new Date(job.startedAt).toISOString()}
                          title={formatAbsoluteTime(job.startedAt)}
                        >
                          {formatJobTime(job.startedAt, now)}
                        </time>
                        {" · "}
                        <span className="mono">{exitLabel(job.exitCode)}</span>
                      </span>
                    </span>
                    <Badge tone={status.tone} icon={status.icon}>
                      {status.label}
                    </Badge>
                    <Icon name="arrow-right" size={14} />
                  </button>
                );
              })}
            </div>
          )}
        </Section>

        <Section
          title="Quick actions"
          description="Open a local surface without leaving the dashboard."
        >
          <div className="pilot-list">
            <button type="button" className="pilot-row menu-item" aria-label="Open Terminal" onClick={onOpenTerminal}>
              <Icon name="terminal" size={18} />
              <span className="pilot-copy">
                <strong>Terminal</strong>
                <span>Local PTY shell as your user. Closing a tab reaps the child.</span>
              </span>
              <Icon name="arrow-right" size={14} />
            </button>
            <button type="button" className="pilot-row menu-item" aria-label="Open Nmap" onClick={onOpenNmap}>
              <Icon name="network" size={18} />
              <span className="pilot-copy">
                <strong>Nmap</strong>
                <span>Profiles with a validated target, live output, cancel, and export.</span>
              </span>
              <Icon name="arrow-right" size={14} />
            </button>
          </div>
        </Section>
      </div>

      <div className="home-grid">
        <Section
          title="Doctor"
          description={`Toolchain, helper, adapters, and disk · ${info.os}/${info.arch}`}
          actions={
            <button type="button" className="btn btn-sm" onClick={onRefresh} disabled={refreshing}>
              <Icon name="refresh" size={14} />
              {refreshing ? "Checking…" : "Re-run"}
            </button>
          }
        >
          {!report ? (
            <EmptyState
              icon="activity"
              title="No doctor report"
              description="Run the doctor to check the toolchain, helper, adapter inventory, and free disk."
              action={
                <button type="button" className="btn btn-sm" onClick={onRefresh}>
                  Run doctor
                </button>
              }
            />
          ) : (
            <div className="doctor-body">
              {report.stale_netns ? (
                <div className="inline-warning" role="alert">
                  <Icon name="triangle-alert" size={16} />
                  <span>A stale Crucible network namespace was found. Cleanup is required before capture.</span>
                </div>
              ) : null}

              <div className="doctor-facts">
                <div className="doctor-fact">
                  <span>Helper</span>
                  <Badge tone={report.helper ? "safe" : "warn"} icon={report.helper ? "check" : "x"}>
                    {report.helper ? "Ready" : "Missing"}
                  </Badge>
                </div>
                <div className="doctor-fact">
                  <span>Disk free</span>
                  <strong className="mono">{report.disk_free_gb.toFixed(1)} GB</strong>
                </div>
                <div className="doctor-fact">
                  <span>Stale namespace</span>
                  <Badge tone={report.stale_netns ? "danger" : "safe"} icon={report.stale_netns ? "x" : "check"}>
                    {report.stale_netns ? "Found" : "None"}
                  </Badge>
                </div>
              </div>

              {report.notes.length > 0 ? (
                <ul className="note-list">
                  {report.notes.map((note, index) => (
                    <li key={`${index}-${note}`}>{note}</li>
                  ))}
                </ul>
              ) : null}

              <div className="doctor-block">
                <div className="doctor-block-head">
                  <h3>Required tools</h3>
                  <span className="mono">{requiredMissing.length} missing</span>
                </div>
                <ToolTable
                  tools={tools.filter((tool) => tool.required)}
                  emptyLabel="No required tools reported."
                />
              </div>

              {optionalMissing.length > 0 ? (
                <div className="doctor-block">
                  <div className="doctor-block-head">
                    <h3>Optional tools missing</h3>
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
                  <h3>Adapter inventory</h3>
                  <span className="mono">{adapters.length}</span>
                </div>
                {adapters.length === 0 ? (
                  <p className="muted-note">No adapters reported. Connect an external adapter to probe monitor mode.</p>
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
                            {adapter.internal ? "Internal" : "External"}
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
          title="Safety Mode"
          description="Normal-app CVE content only"
          actions={
            <Badge tone={SAFETY_TONES[mode]} icon={safetyIcon}>
              {SAFETY_LABELS[mode]}
            </Badge>
          }
        >
          <div className={`safety-summary safety-summary-${mode}`}>
            <div className="safety-summary-head">
              <Icon name={safetyIcon} size={20} />
              <div>
                <strong>{SAFETY_LABELS[mode]}</strong>
                <p>{SAFETY_DESCRIPTIONS[mode]}</p>
              </div>
            </div>
            <p className="safety-summary-scope">{SAFETY_SCOPE}</p>
            <div className="safety-split">
              <div>
                <h3>Gates</h3>
                <p>Crucible-authored CVE checks against real devices.</p>
              </div>
              <div>
                <h3>Does not gate</h3>
                <ul>
                  {SAFETY_NEVER_GATES.map((item) => (
                    <li key={item}>{item}</li>
                  ))}
                </ul>
              </div>
            </div>
            <div className="button-row">
              <button type="button" className="btn btn-sm" onClick={() => onNavigate("settings")}>
                Open Safety settings
              </button>
              <button type="button" className="btn btn-ghost btn-sm" onClick={onOpenPalette}>
                Switch in palette
              </button>
            </div>
          </div>
        </Section>
      </div>
    </div>
  );
}
