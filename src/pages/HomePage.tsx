import type { Adapter, AppInfo, DoctorReport, Settings, ToolReport } from "../platform/api";
import type { Tone } from "../components/Badge";
import { Badge } from "../components/Badge";
import { EmptyState } from "../components/EmptyState";
import { Icon } from "../components/Icon";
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
  refreshing: boolean;
  onRefresh: () => void;
  onNavigate: (destination: Destination) => void;
  onOpenPalette: () => void;
};

function plural(count: number, word: string): string {
  return `${count} ${word}${count === 1 ? "" : "s"}`;
}

export function HomePage({
  info,
  settings,
  tools,
  adapters,
  report,
  refreshing,
  onRefresh,
  onNavigate,
  onOpenPalette,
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
