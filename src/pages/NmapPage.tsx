import { useRef, useState, type FormEvent, type UIEvent } from "react";
import { Badge, type Tone } from "../components/Badge";
import { EmptyState } from "../components/EmptyState";
import { ErrorBanner } from "../components/ErrorBanner";
import { Icon, type IconName } from "../components/Icon";
import { PageHeader } from "../components/PageHeader";
import { Section } from "../components/Section";
import { StatusCard } from "../components/StatusCard";
import {
  capLines,
  formatArgs,
  formatElapsed,
  jobElapsed,
  jobSummary,
  parseExtraArgs,
} from "../features/jobs/model";
import type { JobRecord, JobStatus, NmapProfile } from "../platform/api";
import "./nmap.css";

type NmapPageProps = {
  profiles: NmapProfile[];
  jobs: JobRecord[];
  activeJobId: string | null;
  activeLines: string[];
  activeStatus: JobStatus | null;
  error: string;
  notice: string;
  onRun: (profileId: string, target: string, extraArgs: string[]) => void;
  onCancel: () => void;
  onExport: (format: "xml" | "text") => void;
  onBack: () => void;
};

const CONSOLE_LINE_CAP = 2_000;
const CONSOLE_CAP_LABEL = CONSOLE_LINE_CAP.toLocaleString("en-US");
const STDERR_PREFIXES = ["stderr:", "[stderr]", "!stderr!"];

const STATUS_LABELS: Record<JobStatus, string> = {
  running: "Running",
  exited: "Exited",
  cancelled: "Cancelled",
  failed: "Failed",
};

function describeError(error: unknown): string {
  return error instanceof Error ? error.message : String(error);
}

function shortJobId(jobId: string): string {
  return jobId.length > 10 ? `${jobId.slice(0, 10)}…` : jobId;
}

function statusTone(status: JobStatus | null, exitCode: number | null): Tone {
  if (status === "running") return "info";
  if (status === "exited") {
    if (exitCode === null) return "neutral";
    return exitCode === 0 ? "safe" : "warn";
  }
  if (status === "failed") return "danger";
  return "neutral";
}

function statusIcon(status: JobStatus | null, exitCode: number | null): IconName {
  if (status === "running") return "activity";
  if (status === "exited") {
    if (exitCode === null) return "info";
    return exitCode === 0 ? "circle-check" : "triangle-alert";
  }
  if (status === "cancelled") return "x";
  if (status === "failed") return "octagon-alert";
  return "info";
}

function exitDetail(status: JobStatus | null, exitCode: number | null): string {
  if (status === "running") return "Run still in progress";
  if (status === "cancelled") return "Cancelled before exit";
  if (status === "failed") return "Runner reported a failure";
  if (exitCode === null) return "No exit code recorded";
  return exitCode === 0 ? "Clean exit" : "Non-zero exit";
}

function isStderrLine(line: string): boolean {
  const head = line.trimStart().toLowerCase();
  return STDERR_PREFIXES.some((prefix) => head.startsWith(prefix));
}

function formatStartedAt(timestamp: number): string {
  if (!Number.isFinite(timestamp) || timestamp <= 0) return "—";
  return new Date(timestamp).toLocaleString("en-US", {
    month: "short",
    day: "numeric",
    hour: "2-digit",
    minute: "2-digit",
  });
}

function startedIso(timestamp: number): string | undefined {
  if (!Number.isFinite(timestamp) || timestamp <= 0) return undefined;
  return new Date(timestamp).toISOString();
}

export function NmapPage({
  profiles,
  jobs,
  activeJobId,
  activeLines,
  activeStatus,
  error,
  notice,
  onRun,
  onCancel,
  onExport,
  onBack,
}: NmapPageProps) {
  const [profileId, setProfileId] = useState("");
  const [target, setTarget] = useState("");
  const [extraArgsInput, setExtraArgsInput] = useState("");
  const [formError, setFormError] = useState("");
  const pinnedToBottom = useRef(true);
  const consoleJobKey = useRef<string | null>(null);

  const activeId = activeJobId && activeJobId.length > 0 ? activeJobId : null;
  const activeJob = activeId ? jobs.find((job) => job.id === activeId) ?? null : null;
  const nmapJobs = jobs.filter((job) => job.tool === "nmap");
  const selectedProfile =
    profiles.find((profile) => profile.id === profileId) ?? profiles[0] ?? null;
  const status = activeId ? activeStatus ?? activeJob?.status ?? null : null;
  const activeIsRunning = activeId !== null && status === "running";
  const visibleLines = capLines(activeLines, CONSOLE_LINE_CAP);
  const exitCode = activeJob?.exitCode ?? null;
  const tone = statusTone(status, exitCode);
  const runDisabledReason = !selectedProfile
    ? "No Nmap profile is available."
    : selectedProfile.rootRequired
      ? "This profile needs root; not available in M1."
      : activeIsRunning
        ? "Cancel the active run before starting another."
        : "";

  const exportNote = activeJob
    ? `Export target: ${jobSummary(activeJob)}.`
    : activeId
      ? `Export target: job ${shortJobId(activeId)}.`
      : "Run a job to enable export.";
  const canExport = activeId !== null && status !== "running";
  const exportLockedNote = canExport
    ? exportNote
    : activeId
      ? `${exportNote} Export unlocks when the run stops.`
      : exportNote;
  const now = Date.now();
  const elapsed = activeJob ? formatElapsed(jobElapsed(activeJob, now)) : "—";
  const statusLabel = status ? STATUS_LABELS[status] : "Idle";
  const statusDetail = activeId ? `Job ${shortJobId(activeId)}` : "No active run";
  const lineDetail =
    activeLines.length > CONSOLE_LINE_CAP
      ? `Showing the last ${CONSOLE_CAP_LABEL}`
      : activeLines.length > 0
        ? "Full buffer visible"
        : "Active output buffer is empty";

  function attachConsole(node: HTMLDivElement | null) {
    if (!node) return;
    const jobKey = node.dataset.job ?? "none";
    if (consoleJobKey.current !== jobKey) {
      consoleJobKey.current = jobKey;
      pinnedToBottom.current = true;
    }
    if (pinnedToBottom.current) {
      node.scrollTop = node.scrollHeight;
    }
  }

  function handleConsoleScroll(event: UIEvent<HTMLDivElement>) {
    const node = event.currentTarget;
    pinnedToBottom.current = node.scrollHeight - node.scrollTop - node.clientHeight < 24;
  }

  function handleRun(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (!selectedProfile || selectedProfile.rootRequired || activeIsRunning) return;
    const cleanTarget = target.trim();
    if (!cleanTarget) return;
    try {
      const extraArgs = parseExtraArgs(extraArgsInput);
      setFormError("");
      onRun(selectedProfile.id, cleanTarget, extraArgs);
    } catch (parseError) {
      setFormError(describeError(parseError));
    }
  }

  function handleProfileChange(nextProfileId: string) {
    setProfileId(nextProfileId);
    setFormError("");
  }

  function handleTargetChange(value: string) {
    setTarget(value);
    setFormError("");
  }

  function handleExtraArgsChange(value: string) {
    setExtraArgsInput(value);
    setFormError("");
  }

  return (
    <div className="page nmap-page">
      <PageHeader
        eyebrow="Network assessment"
        title="Nmap"
        description="Run a profile against one authorized target, watch the live output, and keep the argv, status, and export path with the job."
        actions={
          <button type="button" className="btn" onClick={onBack}>
            <Icon name="arrow-right" size={14} className="nmap-back-icon" />
            Back
          </button>
        }
      />

      {error ? <ErrorBanner title="Nmap failed" message={error} /> : null}

      {notice ? (
        <div className="notice" role="status">
          <Icon name="info" size={14} />
          <span>{notice}</span>
        </div>
      ) : null}

      <Section
        title="Run Nmap"
        description="Profiles supply the base flags; extra args are parsed into an argv array and never passed through a shell."
        actions={<Badge tone="info" icon="network">M1</Badge>}
      >
        {selectedProfile ? (
          <form className="nmap-form" onSubmit={handleRun}>
            <div className="nmap-form-grid">
              <div className="field">
                <label htmlFor="nmap-profile">Profile</label>
                <select
                  id="nmap-profile"
                  className="input"
                  value={selectedProfile.id}
                  onChange={(event) => handleProfileChange(event.target.value)}
                >
                  {profiles.map((profile) => (
                    <option key={profile.id} value={profile.id}>
                      {profile.name}
                      {profile.rootRequired ? " (needs root)" : ""}
                    </option>
                  ))}
                </select>
              </div>

              <div className="field">
                <label htmlFor="nmap-target">Target</label>
                <input
                  id="nmap-target"
                  className="input"
                  value={target}
                  onChange={(event) => handleTargetChange(event.target.value)}
                  placeholder="127.0.0.1 or 192.0.2.0/24"
                  autoFocus
                  autoComplete="off"
                  autoCapitalize="off"
                  spellCheck={false}
                  required
                />
              </div>

              <div className="field nmap-field-args">
                <label htmlFor="nmap-extra-args">Extra args</label>
                <input
                  id="nmap-extra-args"
                  className="input"
                  value={extraArgsInput}
                  onChange={(event) => handleExtraArgsChange(event.target.value)}
                  placeholder="--script http-title"
                  autoComplete="off"
                  autoCapitalize="off"
                  spellCheck={false}
                  aria-invalid={formError ? true : undefined}
                  aria-describedby={
                    formError ? "nmap-extra-hint nmap-form-error" : "nmap-extra-hint"
                  }
                />
                <span className="nmap-field-hint" id="nmap-extra-hint">
                  Quotes group one argument. Example: <code>--script "http-title,http-headers"</code>
                </span>
              </div>
            </div>

            {formError ? (
              <p className="form-error" id="nmap-form-error" role="alert">
                {formError}
              </p>
            ) : null}

            <div className={`nmap-profile${selectedProfile.rootRequired ? " is-root" : ""}`}>
              <div className="nmap-profile-head">
                <span className="nmap-profile-name">{selectedProfile.name}</span>
                {selectedProfile.rootRequired ? (
                  <Badge tone="warn" icon="key">
                    Needs root
                  </Badge>
                ) : (
                  <Badge tone="safe" icon="check">
                    No root
                  </Badge>
                )}
              </div>
              <p>{selectedProfile.description}</p>
              <code className="nmap-profile-args">
                {formatArgs(selectedProfile.args) || "no profile flags"}
              </code>
              {selectedProfile.rootRequired ? (
                <p className="nmap-root-note" id="nmap-root-note">
                  <Icon name="key" size={13} />
                  This profile needs root; not available in M1.
                </p>
              ) : null}
            </div>

            <div className="nmap-form-actions">
              <button
                type="submit"
                className="btn btn-primary"
                disabled={runDisabledReason !== ""}
                title={runDisabledReason || undefined}
                aria-describedby={selectedProfile.rootRequired ? "nmap-root-note" : undefined}
              >
                <Icon name="arrow-right" size={14} />
                Run
              </button>
              <button
                type="button"
                className="btn"
                onClick={onCancel}
                disabled={!activeIsRunning}
              >
                <Icon name="x" size={14} />
                Cancel
              </button>
              <p className="muted-note nmap-form-note">
                {activeIsRunning
                  ? "A run is active. Cancel it before starting another."
                  : `Output is capped at ${CONSOLE_CAP_LABEL} displayed lines. Every plan keeps the XML output path for export.`}
              </p>
            </div>
          </form>
        ) : (
          <EmptyState
            icon="network"
            title="No Nmap profiles"
            description="The backend returned no profiles. Check the Nmap installation in Toolchain, then reopen this page."
            action={
              <button type="button" className="btn btn-sm" onClick={onBack}>
                Back
              </button>
            }
          />
        )}
      </Section>

      <Section
        title="Metrics"
        description="Elapsed time is computed from the job timestamps and refreshed by job events, not a timer."
        actions={
          <Badge tone={tone} icon={statusIcon(status, exitCode)}>
            {statusLabel}
          </Badge>
        }
      >
        <div className="status-grid nmap-metrics">
          <StatusCard
            label="Status"
            value={statusLabel}
            detail={statusDetail}
            icon={statusIcon(status, exitCode)}
            tone={tone}
          />
          <StatusCard
            label="Exit code"
            value={exitCode ?? "—"}
            detail={exitDetail(status, exitCode)}
            icon="terminal"
            tone={statusTone(status, exitCode)}
          />
          <StatusCard
            label="Elapsed"
            value={elapsed}
            detail={
              activeJob
                ? `Started ${formatStartedAt(activeJob.startedAt)}`
                : "No timestamps to compare"
            }
            icon="activity"
            tone={activeJob ? "accent" : "neutral"}
          />
          <StatusCard
            label="Output lines"
            value={activeLines.length.toLocaleString("en-US")}
            detail={lineDetail}
            icon="terminal"
            tone="neutral"
          />
        </div>
      </Section>

      <div className="nmap-workbench">
        <Section
          className="nmap-console-panel"
          title="Live console"
          description="The view follows new output only while you are already at the bottom."
          actions={
            <Badge tone="neutral">
              {visibleLines.length.toLocaleString("en-US")} shown
            </Badge>
          }
          flush
        >
          {visibleLines.length > 0 ? (
            <div
              className="nmap-console"
              role="log"
              aria-label="Nmap scan output"
              aria-live="polite"
              aria-relevant="additions"
              tabIndex={0}
              ref={attachConsole}
              onScroll={handleConsoleScroll}
              data-job={activeId ?? "none"}
            >
              {visibleLines.map((line, index) => (
                <div
                  className={`nmap-console-line${isStderrLine(line) ? " is-stderr" : ""}`}
                  key={index}
                >
                  {line}
                </div>
              ))}
            </div>
          ) : activeId ? (
            <div className="nmap-console" role="status" data-job={activeId}>
              <span className="nmap-console-waiting">
                Waiting for output from job {shortJobId(activeId)}…
              </span>
            </div>
          ) : (
            <div className="nmap-console-body">
              <EmptyState
                icon="terminal"
                title="No scan output yet"
                description={`Choose a profile, enter an authorized target, and run it. Output streams here and keeps the newest ${CONSOLE_CAP_LABEL} lines on screen.`}
              />
            </div>
          )}
        </Section>

        <Section
          title="Recent runs"
          description="Newest first. Export uses the active run; open an older job from the dashboard to load its output and status here."
          actions={
            <>
              <button
                type="button"
                className="btn btn-sm"
                onClick={() => onExport("xml")}
                disabled={!canExport}
                title={canExport ? "Export the Nmap XML output" : exportLockedNote}
              >
                Export XML
              </button>
              <button
                type="button"
                className="btn btn-sm"
                onClick={() => onExport("text")}
                disabled={!canExport}
                title={canExport ? "Export the job text log" : exportLockedNote}
              >
                Export text
              </button>
            </>
          }
        >
          {nmapJobs.length > 0 ? (
            <div className="nmap-job-list">
              {nmapJobs.map((job) => {
                const jobStatus = job.id === activeId ? status ?? job.status : job.status;
                const isActive = job.id === activeId;
                return (
                  <article
                    key={job.id}
                    className={`nmap-job${isActive ? " is-active" : ""}`}
                    title={jobSummary(job)}
                  >
                    <span className="nmap-job-head">
                      <span className="nmap-job-tool mono">{job.tool}</span>
                      <span className="nmap-job-badges">
                        {isActive ? <span className="nmap-job-active">Active</span> : null}
                        <Badge
                          tone={statusTone(jobStatus, job.exitCode)}
                          icon={statusIcon(jobStatus, job.exitCode)}
                        >
                          {STATUS_LABELS[jobStatus]}
                        </Badge>
                      </span>
                    </span>
                    <span className="nmap-job-args mono">
                      {formatArgs(job.args) || "no arguments"}
                    </span>
                    <span className="nmap-job-meta">
                      <time className="nmap-job-started" dateTime={startedIso(job.startedAt)}>
                        <Icon name="activity" size={12} />
                        {formatStartedAt(job.startedAt)}
                      </time>
                      <span className="nmap-job-exit">exit {job.exitCode ?? "—"}</span>
                    </span>
                  </article>
                );
              })}
            </div>
          ) : (
            <EmptyState
              icon="activity"
              title="No Nmap runs yet"
              description="Finished and cancelled runs appear here with their argv, status, started time, and exit code."
            />
          )}
          <p className="nmap-export-note">{exportLockedNote}</p>
        </Section>
      </div>
    </div>
  );
}
