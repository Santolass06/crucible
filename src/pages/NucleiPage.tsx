import { useRef, useState, type FormEvent, type UIEvent } from "react";
import { Badge } from "../components/Badge";
import { EmptyState } from "../components/EmptyState";
import { ErrorBanner } from "../components/ErrorBanner";
import { Icon } from "../components/Icon";
import { PageHeader } from "../components/PageHeader";
import { Section } from "../components/Section";
import {
  SEVERITIES,
  capLines,
  formatFindingCount,
  severityTone,
  toggleSeverity,
  type Severity,
} from "../features/nuclei/model";
import type { NucleiFinding } from "../platform/api";
import "./lan-nuclei.css";

type NucleiPageProps = {
  findings: NucleiFinding[];
  lines: string[];
  running: boolean;
  error: string;
  notice: string;
  onRun: (target: string, severities: string[]) => void;
  onCancel: () => void;
  onBack: () => void;
};

const CONSOLE_LINE_CAP = 2_000;
const CONSOLE_CAP_LABEL = CONSOLE_LINE_CAP.toLocaleString("en-US");
const MAX_TARGET_LENGTH = 2_048;
const UNKNOWN = "—";
const HOST_OR_IP = /^(?:[A-Za-z0-9](?:[A-Za-z0-9.-]*[A-Za-z0-9])?|\[[0-9A-Fa-f:.]+\])(?::\d{1,5})?$/;

function hasControlCharacter(value: string): boolean {
  return Array.from(value).some((character) => {
    const code = character.charCodeAt(0);
    return code < 32 || code === 127;
  });
}

function validateTarget(input: string): string {
  if (!input) return "Enter one target URL, host, or IP address.";
  if (input.length > MAX_TARGET_LENGTH) {
    return "Keep the target to 2048 characters or fewer.";
  }
  if (/\s/.test(input)) return "Target cannot contain spaces.";
  if (hasControlCharacter(input)) {
    return "Target cannot contain control characters.";
  }
  if (/^https?:\/\//i.test(input)) {
    const remainder = input.replace(/^https?:\/\//i, "");
    return remainder && !/^[/?#]/.test(remainder)
      ? ""
      : "Enter a complete http(s) URL.";
  }
  return HOST_OR_IP.test(input) ? "" : "Use an http(s) URL, hostname, or IP address.";
}

function formatTimestamp(timestamp: string): string {
  if (!timestamp.trim()) return UNKNOWN;
  const date = new Date(timestamp);
  if (Number.isNaN(date.getTime())) return timestamp;
  return date.toLocaleString("en-US", {
    month: "short",
    day: "numeric",
    hour: "2-digit",
    minute: "2-digit",
  });
}

function uniqueReferences(references: readonly string[]): string[] {
  return [
    ...new Set(
      references.map((reference) => reference.trim()).filter((reference) => reference.length > 0),
    ),
  ];
}


export function NucleiPage({
  findings,
  lines,
  running,
  error,
  notice,
  onRun,
  onCancel,
  onBack,
}: NucleiPageProps) {
  const [target, setTarget] = useState("");
  const [severities, setSeverities] = useState<Severity[]>(() => [...SEVERITIES]);
  const [formError, setFormError] = useState("");
  const pinnedToBottom = useRef(true);
  const consoleRunKey = useRef<string | null>(null);

  const visibleLines = capLines(lines, CONSOLE_LINE_CAP);
  const noSeverity = severities.length === 0;
  const runDisabledReason = running
    ? "Cancel the active run before starting another."
    : noSeverity
      ? "Select at least one severity."
      : "";

  function attachConsole(node: HTMLDivElement | null) {
    if (!node) return;
    const runKey = node.dataset.run ?? "idle";
    if (consoleRunKey.current !== runKey) {
      consoleRunKey.current = runKey;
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
    if (running || noSeverity) return;
    const cleanTarget = target.trim();
    const nextError = validateTarget(cleanTarget);
    setFormError(nextError);
    if (nextError) return;
    onRun(cleanTarget, [...severities]);
  }

  function handleTargetChange(value: string) {
    setTarget(value);
    if (formError) setFormError("");
  }

  function handleSeverityChange(severity: Severity) {
    setSeverities((current) => toggleSeverity(current, severity));
    if (formError) setFormError("");
  }

  return (
    <div className="page nuclei-page">
      <PageHeader
        eyebrow="Network assessment"
        title="Nuclei"
        description="Test one authorized target with a severity filter, read parsed findings, and follow the live console. Nuclei sends real HTTP requests, so only run it against systems you own or have written permission to test."
        actions={
          <button type="button" className="btn" onClick={onBack}>
            <Icon name="arrow-right" size={14} className="ln-back-icon" />
            Back
          </button>
        }
      />

      {error ? <ErrorBanner title="Nuclei failed" message={error} /> : null}

      {notice ? (
        <div className="notice" role="status">
          <Icon name="info" size={14} />
          <span>{notice}</span>
        </div>
      ) : null}

      <Section
        title="Run Nuclei"
        description="One target per run. The backend builds an argv array with no shell and parses JSONL findings; malformed and duplicate lines are ignored."
        actions={
          <Badge tone="info" icon="search">
            M2A
          </Badge>
        }
      >
        <form className="nuclei-form" onSubmit={handleRun}>
          <div className="nuclei-form-grid">
            <div className="field">
              <label htmlFor="nuclei-target">Target</label>
              <input
                id="nuclei-target"
                className="input"
                value={target}
                onChange={(event) => handleTargetChange(event.target.value)}
                placeholder="https://192.168.1.10"
                autoFocus
                autoComplete="off"
                autoCapitalize="off"
                spellCheck={false}
                required
                aria-invalid={formError ? true : undefined}
                aria-describedby={
                  formError ? "nuclei-target-hint nuclei-form-error" : "nuclei-target-hint"
                }
              />
              <span className="nuclei-hint" id="nuclei-target-hint">
                http(s) URL, hostname, or IP, up to 2048 characters. No whitespace or control
                characters.
              </span>
            </div>

            <fieldset className="nuclei-severities" aria-describedby="nuclei-severity-hint">
              <legend>Severities</legend>
              <div className="nuclei-severity-grid">
                {SEVERITIES.map((severity) => (
                  <label className="nuclei-severity" key={severity}>
                    <input
                      type="checkbox"
                      checked={severities.includes(severity)}
                      onChange={() => handleSeverityChange(severity)}
                    />
                    <Badge tone={severityTone(severity)}>{severity}</Badge>
                  </label>
                ))}
              </div>
              <span className="nuclei-hint" id="nuclei-severity-hint">
                All severities run by default. {severities.length} of {SEVERITIES.length} selected.
              </span>
            </fieldset>
          </div>

          {formError ? (
            <p className="form-error" id="nuclei-form-error" role="alert">
              {formError}
            </p>
          ) : null}

          <div className="nuclei-form-actions">
            <button
              type="submit"
              className="btn btn-primary"
              disabled={runDisabledReason !== ""}
              title={runDisabledReason || undefined}
            >
              <Icon name="arrow-right" size={14} />
              {running ? "Running…" : "Run"}
            </button>
            <button type="button" className="btn" onClick={onCancel} disabled={!running}>
              <Icon name="x" size={14} />
              Cancel
            </button>
            <p className="muted-note nuclei-form-note">
              {running
                ? "A run is active. The console streams output; findings are parsed when the job finishes. Cancel stops the process."
                : "Template management and remote updates are not part of M2A; the installed template set is used as-is."}
            </p>
          </div>
        </form>
      </Section>

      <div className="nuclei-workbench">
        <Section
          title="Findings"
          description="Newest first. Duplicates by template, host, and matched URL are removed by the parser."
          actions={
            <>
              <Badge tone="neutral">{formatFindingCount(findings.length)}</Badge>
              {running ? (
                <Badge tone="info" icon="activity">
                  Running
                </Badge>
              ) : null}
            </>
          }
        >
          {findings.length > 0 ? (
            <div className="nuclei-findings">
              {error && !running ? (
                <p className="nuclei-stale">Showing findings from the last completed run.</p>
              ) : null}
              {findings.map((finding, index) => {
                const references = uniqueReferences(finding.references);
                return (
                  <article
                    className="nuclei-finding"
                    data-severity={finding.severity}
                    key={`${finding.templateId}-${finding.host}-${finding.matchedAt}-${index}`}
                  >
                    <header className="nuclei-finding-head">
                      <Badge tone={severityTone(finding.severity)}>{finding.severity}</Badge>
                      <h3>{finding.name.trim() || finding.templateId.trim() || "Unnamed finding"}</h3>
                      <code className="nuclei-template">
                        {finding.templateId.trim() || UNKNOWN}
                      </code>
                    </header>

                    <dl className="nuclei-finding-meta">
                      <div>
                        <dt>Host</dt>
                        <dd className="mono">{finding.host.trim() || UNKNOWN}</dd>
                      </div>
                      <div>
                        <dt>Matched at</dt>
                        <dd className="mono">{finding.matchedAt.trim() || UNKNOWN}</dd>
                      </div>
                      <div>
                        <dt>Observed</dt>
                        <dd>{formatTimestamp(finding.timestamp)}</dd>
                      </div>
                    </dl>

                    {finding.description.trim() ? (
                      <p className="nuclei-finding-description">{finding.description}</p>
                    ) : null}

                    <div className="nuclei-finding-references">
                      <span className="nuclei-references-label">References</span>
                      {references.length > 0 ? (
                        <ul>
                          {references.map((reference, referenceIndex) => (
                            <li key={`${reference}-${referenceIndex}`}>
                              <span className="mono">{reference}</span>
                            </li>
                          ))}
                        </ul>
                      ) : (
                        <span className="nuclei-reference-none">{UNKNOWN}</span>
                      )}
                    </div>
                  </article>
                );
              })}
            </div>
          ) : running ? (
            <EmptyState
              icon="activity"
              title="Scan in progress"
              description="The console shows live progress. Findings appear when the job finishes and its JSONL output is parsed."
            />
          ) : (
            <EmptyState
              icon="search"
              title="No findings yet"
              description={
                error
                  ? "The last run did not produce findings. Fix the error above and run again."
                  : "Run a target with the selected severities. No findings means no installed template matched, not that the target is safe."
              }
            />
          )}
        </Section>

        <Section
          className="nuclei-console-panel"
          title="Console"
          description={`Live output capped at the newest ${CONSOLE_CAP_LABEL} lines. The view follows output only while you are at the bottom.`}
          actions={<Badge tone="neutral">{visibleLines.length.toLocaleString("en-US")} shown</Badge>}
          flush
        >
          {visibleLines.length > 0 ? (
            <div
              className="nuclei-console"
              role="log"
              aria-label="Nuclei console output"
              aria-live="polite"
              aria-relevant="additions"
              tabIndex={0}
              ref={attachConsole}
              onScroll={handleConsoleScroll}
              data-run={running ? "active" : "idle"}
            >
              {visibleLines.map((line, index) => (
                <div className="nuclei-console-line" key={index}>
                  {line}
                </div>
              ))}
            </div>
          ) : running ? (
            <div className="nuclei-console" role="status" data-run="active">
              <span className="nuclei-console-waiting">Waiting for Nuclei output…</span>
            </div>
          ) : (
            <div className="nuclei-console-empty">
              <EmptyState
                icon="terminal"
                title="No console output yet"
                description={`Run a target to stream Nuclei output here. The newest ${CONSOLE_CAP_LABEL} lines stay available on screen.`}
              />
            </div>
          )}
        </Section>
      </div>
    </div>
  );
}
