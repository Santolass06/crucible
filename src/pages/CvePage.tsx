import { useMemo, useState, type FormEvent } from "react";
import { Badge } from "../components/Badge";
import { EmptyState } from "../components/EmptyState";
import { ErrorBanner } from "../components/ErrorBanner";
import { Icon } from "../components/Icon";
import { PageHeader } from "../components/PageHeader";
import { Section } from "../components/Section";
import {
  MODULES,
  SEVERITIES,
  confidenceLabel,
  deviceClassLabel,
  evidenceLabel,
  filterEntries,
  formatBytes,
  formatCvss,
  formatDate,
  formatTimestamp,
  formatVariantCount,
  installedBaseLabel,
  moduleLabel,
  reasonCopy,
  severityTone,
  shortDigest,
  statusLabel,
  statusTone,
  stillSupportedLabel,
  validateTarget,
  variantModeLabel,
  variantModeTone,
  waveLabel,
} from "../features/cve/model";
import type {
  CveEntry,
  CveModule,
  CvePackView,
  CveRunRecord,
  CveSeverity,
  CveVariant,
} from "../platform/api";
import type { SafetyMode } from "../features/safety/model";
import "./cve.css";

type CvePageProps = {
  pack: CvePackView | null;
  runs: CveRunRecord[];
  loading: boolean;
  running: boolean;
  error: string;
  notice: string;
  onRefresh: () => void;
  onRun: (entryId: string, variantId: string, target: string) => void;
  onBack: () => void;
};

const UNKNOWN = "—";

function variantRequests(variant: CveVariant): string {
  return `${variant.maxRequests} requests · ${(variant.timeoutMs / 1000).toFixed(1)}s each`;
}

function RunEvidence({ run }: { run: CveRunRecord }) {
  return (
    <div className="cve-evidence">
      <div className="cve-evidence-grid">
        <div>
          <span>Baseline</span>
          <strong>{run.evidence.baselineStatus ?? UNKNOWN}</strong>
        </div>
        <div>
          <span>Probe</span>
          <strong>{run.evidence.probeStatus ?? UNKNOWN}</strong>
        </div>
        <div>
          <span>Content type</span>
          <strong>{run.evidence.contentType ?? UNKNOWN}</strong>
        </div>
        <div>
          <span>Body size</span>
          <strong>{formatBytes(run.evidence.bodyBytes)}</strong>
        </div>
        <div>
          <span>Requests</span>
          <strong>{run.evidence.requestsSent}</strong>
        </div>
        <div>
          <span>Duration</span>
          <strong>{run.evidence.durationMs} ms</strong>
        </div>
      </div>
      <p className="cve-hash">
        <span>Body SHA-256</span>
        <code title={run.evidence.bodySha256 ?? undefined}>
          {run.evidence.bodySha256 ? shortDigest(run.evidence.bodySha256, 24) : UNKNOWN}
        </code>
      </p>
      <div className="cve-chips">
        {run.evidence.matched.map((label) => (
          <Badge key={`matched-${label}`} tone="safe">
            matched {label}
          </Badge>
        ))}
        {run.evidence.failed.map((label) => (
          <Badge key={`failed-${label}`} tone="neutral">
            missed {label}
          </Badge>
        ))}
      </div>
    </div>
  );
}

function RunCard({ run }: { run: CveRunRecord }) {
  return (
    <article className={`cve-result cve-result-${run.status}`} aria-live="polite">
      <header className="cve-result-head">
        <div>
          <Badge tone={statusTone(run.status)} icon={run.status === "vulnerable" ? "octagon-alert" : "shield"}>
            {statusLabel(run.status)}
          </Badge>
          <Badge tone="neutral">{confidenceLabel(run.confidence)}</Badge>
          <Badge tone={variantModeTone(run.variantMode)}>Variant mode: {variantModeLabel(run.variantMode)}</Badge>
        </div>
        <span className="cve-result-time">{formatTimestamp(run.finishedAt)}</span>
      </header>
      <p className="cve-result-reason">{reasonCopy(run.reason)}</p>
      <dl className="cve-result-meta">
        <div>
          <dt>Target</dt>
          <dd className="mono">{run.target}</dd>
        </div>
        <div>
          <dt>Variant</dt>
          <dd className="mono">{run.variantId}</dd>
        </div>
        <div>
          <dt>Mode used</dt>
          <dd>{variantModeLabel(run.mode)}</dd>
        </div>
        <div>
          <dt>Reason code</dt>
          <dd className="mono">{run.reason}</dd>
        </div>
      </dl>
      <RunEvidence run={run} />
      {run.status === "unknown" ? (
        <p className="cve-unknown-note">
          <Icon name="info" size={14} />
          No evidence either way. Do not treat this as safe; investigate manually or try the patched control.
        </p>
      ) : null}
      {run.status === "safe" ? (
        <p className="cve-safe-note">
          Confirmed negative behavior, not a full patch audit. Version-only or fingerprint evidence is never
          reported as safe.
        </p>
      ) : null}
    </article>
  );
}

function EntryList({
  entries,
  selectedId,
  onSelect,
}: {
  entries: CveEntry[];
  selectedId: string | null;
  onSelect: (id: string) => void;
}) {
  return (
    <ul className="cve-list">
      {entries.map((entry) => (
        <li key={entry.id}>
          <button
            type="button"
            className={`cve-list-item${entry.id === selectedId ? " is-active" : ""}`}
            aria-current={entry.id === selectedId ? "true" : undefined}
            onClick={() => onSelect(entry.id)}
          >
            <span className="cve-list-title">{entry.title}</span>
            <span className="cve-list-badges">
              <Badge tone={severityTone(entry.severity)}>{entry.severity}</Badge>
              {entry.kev ? <Badge tone="danger">KEV</Badge> : null}
              <Badge tone="neutral">{moduleLabel(entry.module)}</Badge>
            </span>
            <span className="cve-list-meta">
              <span className="mono">{entry.id}</span>
              <span>{formatVariantCount(entry.variants.length)}</span>
              <span>{installedBaseLabel(entry.market.installedBase)}</span>
            </span>
          </button>
        </li>
      ))}
    </ul>
  );
}

function EntryDetail({
  entry,
  packMode,
  run,
  running,
  target,
  formError,
  onTargetChange,
  onRun,
}: {
  entry: CveEntry;
  packMode: SafetyMode;
  run: CveRunRecord | null;
  running: boolean;
  target: string;
  formError: string;
  onTargetChange: (value: string) => void;
  onRun: (variant: CveVariant) => void;
}) {
  return (
    <div className="cve-detail-stack">
      <Section
        title={entry.id}
        description={entry.title}
        actions={<Badge tone={severityTone(entry.severity)}>{entry.severity}</Badge>}
      >
        <div className="cve-detail">
          <div className="cve-detail-badges">
            {entry.kev ? <Badge tone="danger">KEV {entry.kevAdded ? formatDate(entry.kevAdded) : ""}</Badge> : null}
            <Badge tone="neutral">{moduleLabel(entry.module)}</Badge>
            <Badge tone="neutral">{deviceClassLabel(entry.deviceClass)}</Badge>
            <Badge tone="info">{evidenceLabel(entry.evidence)}</Badge>
            <Badge tone={entry.market.stillSupported === "true" ? "safe" : "warn"}>
              {stillSupportedLabel(entry.market.stillSupported)}
            </Badge>
            <Badge tone="neutral">{waveLabel(entry.market.wave)}</Badge>
          </div>

          <div className="cve-facts">
            <div className="cve-fact">
              <span>CVSS</span>
              <strong>{formatCvss(entry.cvss.score)} · {entry.cvss.version}</strong>
              <small className="mono">{entry.cvss.vector}</small>
            </div>
            <div className="cve-fact">
              <span>Published</span>
              <strong>{formatDate(entry.published)}</strong>
              <small>{entry.cvss.source}</small>
            </div>
            <div className="cve-fact">
              <span>Affected</span>
              <strong>{entry.affected.vendor} {entry.affected.product}</strong>
              <small>{entry.affected.versions}</small>
            </div>
            <div className="cve-fact">
              <span>Fixed</span>
              <strong>{entry.affected.fixed ?? UNKNOWN}</strong>
              <small>{installedBaseLabel(entry.market.installedBase)} installed base</small>
            </div>
          </div>

          <div className="cve-copy-block">
            <h3>Why it matters</h3>
            <p>{entry.market.prevalence}</p>
          </div>

          <div className="cve-copy-block">
            <h3>Remediation</h3>
            <p>{entry.remediation}</p>
          </div>

          <div className="cve-run-panel">
            <div className="cve-run-head">
              <div>
                <h3>Run a visible variant</h3>
                <p>
                  HTTP only, IPv4 or IPv4:port. Two GET requests: a product baseline and one probe. No redirects,
                  no body storage, no session. TLS/HTTPS targets are not supported in M2B.
                </p>
              </div>
              <Badge tone="info" icon="shield">
                Safety Mode {variantModeLabel(packMode)}
              </Badge>
            </div>
            <form className="cve-run-form" onSubmit={(event: FormEvent) => event.preventDefault()}>
              <div className="field">
                <label htmlFor={`cve-target-${entry.id}`}>Target</label>
                <input
                  id={`cve-target-${entry.id}`}
                  className="input"
                  value={target}
                  onChange={(event) => onTargetChange(event.target.value)}
                  placeholder="192.168.1.10 or 192.168.1.10:8080"
                  autoComplete="off"
                  autoCapitalize="off"
                  spellCheck={false}
                  aria-invalid={formError ? true : undefined}
                  aria-describedby={formError ? `cve-target-error-${entry.id}` : `cve-target-hint-${entry.id}`}
                />
                <span className="cve-hint" id={`cve-target-hint-${entry.id}`}>
                  IPv4 only in M2B. No URL, hostname, DNS, credentials or path. Authorized targets only.
                </span>
                {formError ? (
                  <span className="cve-form-error" id={`cve-target-error-${entry.id}`} role="alert">
                    {formError}
                  </span>
                ) : null}
              </div>
              <div className="cve-variants">
                {entry.variants.map((variant) => (
                  <div className="cve-variant" key={variant.id}>
                    <div className="cve-variant-head">
                      <div>
                        <strong>{variant.title}</strong>
                        <span className="mono cve-variant-id">{variant.id}</span>
                      </div>
                      <div className="cve-variant-badges">
                        <Badge tone={variantModeTone(variant.mode)}>{variantModeLabel(variant.mode)}</Badge>
                        <Badge tone="neutral">{variantRequests(variant)}</Badge>
                      </div>
                    </div>
                    <p>{variant.description}</p>
                    {variant.warning ? (
                      <p className="cve-warning">
                        <Icon name="octagon-alert" size={15} />
                        {variant.warning}
                      </p>
                    ) : null}
                    <div className="cve-variant-foot">
                      <span>{variant.notSent.join(" · ")}</span>
                      <button
                        type="button"
                        className="btn btn-primary"
                        disabled={running}
                        onClick={() => onRun(variant)}
                      >
                        <Icon name="shield" size={14} />
                        {running ? "Checking…" : "Run check"}
                      </button>
                    </div>
                  </div>
                ))}
              </div>
            </form>
          </div>

          {run ? (
            <RunCard run={run} />
          ) : (
            <p className="muted-note cve-no-run">
              No check has run for this entry in this session. The result appears here and in Recent checks.
            </p>
          )}

          <details className="cve-controls">
            <summary>False-positive and patched controls</summary>
            <div className="cve-controls-grid">
              <div>
                <h3>False-positive control</h3>
                <p>{entry.falsePositive}</p>
              </div>
              <div>
                <h3>Patched control</h3>
                <p>{entry.patchedControl}</p>
              </div>
            </div>
          </details>

          <div className="cve-copy-block">
            <h3>References</h3>
            <ul className="cve-ref-list">
              {entry.references.map((reference) => (
                <li key={`${reference.type}-${reference.url}`}>
                  <Badge tone="neutral">{reference.type}</Badge>
                  <span className="mono">{reference.url}</span>
                </li>
              ))}
            </ul>
            <p className="muted-note">References are inert text. Crucible opens no external content from the pack.</p>
          </div>
        </div>
      </Section>
    </div>
  );
}

export function CvePage({
  pack,
  runs,
  loading,
  running,
  error,
  notice,
  onRefresh,
  onRun,
  onBack,
}: CvePageProps) {
  const [query, setQuery] = useState("");
  const [moduleFilter, setModuleFilter] = useState<CveModule | "all">("all");
  const [severityFilter, setSeverityFilter] = useState<CveSeverity | "all">("all");
  const [kevOnly, setKevOnly] = useState(false);
  const [selectedId, setSelectedId] = useState<string | null>(null);
  const [target, setTarget] = useState("");
  const [formError, setFormError] = useState("");

  const entries = pack?.entries ?? [];
  const filtered = useMemo(
    () => filterEntries(entries, { query, module: moduleFilter, severity: severityFilter, kevOnly }),
    [entries, query, moduleFilter, severityFilter, kevOnly],
  );
  const selected = filtered.find((entry) => entry.id === selectedId) ?? filtered[0] ?? null;
  const latestRun = selected ? runs.find((run) => run.entryId === selected.id) ?? null : null;
  const visibleRuns = runs.slice(0, 20);

  function handleRun(variant: CveVariant) {
    if (!selected || running) return;
    const nextError = validateTarget(target);
    setFormError(nextError);
    if (nextError) return;
    onRun(selected.id, variant.id, target.trim());
  }

  function clearFilters() {
    setQuery("");
    setModuleFilter("all");
    setSeverityFilter("all");
    setKevOnly(false);
  }

  return (
    <div className="page cve-page">
      <PageHeader
        eyebrow="Normal-app content"
        title="CVE pack"
        description="A curated, evidence-first pack of CVE checks. Read-only HTTP probes, a product baseline before every probe, bounded requests and redacted evidence. The list is filtered by the global Safety Mode; the backend refuses a variant above it."
        actions={
          <>
            <button type="button" className="btn" onClick={onRefresh} disabled={loading}>
              <Icon name="refresh" size={14} />
              {loading ? "Loading…" : "Refresh pack"}
            </button>
            <button type="button" className="btn" onClick={onBack}>
              <Icon name="arrow-right" size={14} className="cve-back-icon" />
              Back
            </button>
          </>
        }
      />

      {error ? <ErrorBanner title="CVE pack failed" message={error} onRetry={onRefresh} /> : null}
      {notice ? (
        <div className="notice" role="status">
          <Icon name="info" size={14} />
          <span>{notice}</span>
        </div>
      ) : null}

      {pack ? (
        <div className="cve-pack-strip panel">
          <div className="cve-pack-copy">
            <Badge tone="safe" icon="shield">
              Pack {pack.packVersion}
            </Badge>
            <Badge tone="neutral">{pack.mode} mode</Badge>
            <span>
              {entries.length} {entries.length === 1 ? "entry" : "entries"} · {pack.license}
            </span>
          </div>
          <div className="cve-pack-meta">
            <span>Published {formatDate(pack.publishedAt)}</span>
            <span>Sources {formatDate(pack.sourcesFetchedAt)}</span>
            <span className="mono" title={pack.entriesSha256}>
              SHA-256 {shortDigest(pack.entriesSha256)}
            </span>
          </div>
        </div>
      ) : null}

      {!pack && loading ? (
        <div className="panel cve-loading">
          <p className="muted-note">Loading the embedded CVE pack…</p>
        </div>
      ) : null}

      {!pack && !loading && !error ? (
        <div className="panel">
          <EmptyState
            icon="shield"
            title="CVE pack unavailable"
            description="The embedded pack did not load. Refresh the pack or inspect the error banner."
            action={
              <button type="button" className="btn" onClick={onRefresh}>
                Refresh pack
              </button>
            }
          />
        </div>
      ) : null}

      {pack ? (
        <>
          <div className="cve-toolbar panel">
            <div className="field cve-search">
              <label htmlFor="cve-search">Search</label>
              <input
                id="cve-search"
                className="input"
                value={query}
                onChange={(event) => setQuery(event.target.value)}
                placeholder="CVE, product, vendor or title"
                autoComplete="off"
                spellCheck={false}
              />
            </div>
            <div className="field">
              <label htmlFor="cve-module">Module</label>
              <select
                id="cve-module"
                className="input"
                value={moduleFilter}
                onChange={(event) => setModuleFilter(event.target.value as CveModule | "all")}
              >
                <option value="all">All modules</option>
                {MODULES.map((module) => (
                  <option key={module} value={module}>
                    {moduleLabel(module)}
                  </option>
                ))}
              </select>
            </div>
            <div className="field">
              <label htmlFor="cve-severity">Severity</label>
              <select
                id="cve-severity"
                className="input"
                value={severityFilter}
                onChange={(event) => setSeverityFilter(event.target.value as CveSeverity | "all")}
              >
                <option value="all">All severities</option>
                {SEVERITIES.map((severity) => (
                  <option key={severity} value={severity}>
                    {severity}
                  </option>
                ))}
              </select>
            </div>
            <label className="cve-kev-toggle">
              <input type="checkbox" checked={kevOnly} onChange={(event) => setKevOnly(event.target.checked)} />
              KEV only
            </label>
          </div>

          <div className="cve-layout">
            <Section
              title="Entries"
              description={`${filtered.length} of ${entries.length} visible in ${variantModeLabel(pack.mode)} mode.`}
              actions={
                filtered.length !== entries.length ? (
                  <button type="button" className="btn btn-ghost btn-sm" onClick={clearFilters}>
                    Clear filters
                  </button>
                ) : null
              }
              flush
              className="cve-list-panel"
            >
              {filtered.length > 0 ? (
                <EntryList
                  entries={filtered}
                  selectedId={selected?.id ?? null}
                  onSelect={(id) => {
                    setSelectedId(id);
                    setFormError("");
                  }}
                />
              ) : (
                <EmptyState
                  icon="search"
                  title="No entries match"
                  description="The current filters hide every entry in this Safety Mode. Clear the filters or change the mode in Settings."
                  action={
                    <button type="button" className="btn" onClick={clearFilters}>
                      Clear filters
                    </button>
                  }
                />
              )}
            </Section>

            {selected ? (
              <EntryDetail
                entry={selected}
                packMode={pack.mode}
                run={latestRun}
                running={running}
                target={target}
                formError={formError}
                onTargetChange={(value) => {
                  setTarget(value);
                  if (formError) setFormError("");
                }}
                onRun={handleRun}
              />
            ) : (
              <div className="panel">
                <EmptyState
                  icon="shield"
                  title="No entries in this mode"
                  description="This pack has no variant visible in the current Safety Mode. Raising the mode is an explicit Settings action."
                />
              </div>
            )}
          </div>

          <Section
            title="Recent checks"
            description="Local history only. Evidence stores statuses, a body hash and condition labels, never the response body."
            actions={<Badge tone="neutral">{runs.length} stored</Badge>}
            flush
          >
            {visibleRuns.length === 0 ? (
              <p className="muted-note cve-history-empty">No checks have run yet.</p>
            ) : (
              <div className="table-wrap">
                <table className="data-table cve-history-table">
                  <thead>
                    <tr>
                      <th>When</th>
                      <th>Entry</th>
                      <th>Variant</th>
                      <th>Target</th>
                      <th>Result</th>
                      <th>Confidence</th>
                      <th>Mode</th>
                    </tr>
                  </thead>
                  <tbody>
                    {visibleRuns.map((run) => (
                      <tr key={run.id}>
                        <td>{formatTimestamp(run.finishedAt)}</td>
                        <td className="mono">{run.entryId}</td>
                        <td>{run.variantId}</td>
                        <td className="mono">{run.target}</td>
                        <td>
                          <Badge tone={statusTone(run.status)}>{statusLabel(run.status)}</Badge>
                        </td>
                        <td>{confidenceLabel(run.confidence)}</td>
                        <td>{variantModeLabel(run.mode)}</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            )}
          </Section>
        </>
      ) : null}
    </div>
  );
}
