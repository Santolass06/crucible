import { useState } from "react";
import { Badge } from "../components/Badge";
import { EmptyState } from "../components/EmptyState";
import { ErrorBanner } from "../components/ErrorBanner";
import { Icon } from "../components/Icon";
import { PageHeader } from "../components/PageHeader";
import { Section } from "../components/Section";
import {
  AUDIT_LEVELS,
  AUDIT_LEVEL_DESCRIPTIONS,
  AUDIT_LEVEL_LABELS,
  auditLevelAllowed,
  auditLevelShipped,
  auditStatusLabel,
  auditStatusTone,
  exposureLabel,
  findingCounts,
  findingTone,
  intrusiveCount,
} from "../features/audit/model";
import type { HomeAuditController } from "../features/audit/useHomeAudit";
import { confidenceLabel, formatTimestamp } from "../features/cve/model";
import type { SafetyMode } from "../features/safety/model";
import type { AuditDevice, AuditFinding, AuditRecord } from "../platform/api";
import "./home-audit.css";

type HomeAuditPageProps = {
  controller: HomeAuditController;
  safetyMode: SafetyMode;
  projectId: string;
  projectName: string;
  onBack: () => void;
};

const UNKNOWN = "—";

function deviceLabel(device: AuditDevice): string {
  return device.hostname ? `${device.ip} · ${device.hostname}` : device.ip;
}

function findingForDevice(finding: AuditFinding, audit: AuditRecord): AuditDevice | undefined {
  return audit.devices.find((device) => device.id === finding.deviceId);
}

function AuditScopeStrip({ audit }: { audit: AuditRecord }) {
  return (
    <div className="audit-scope-strip">
      <span>
        <strong>Scope</strong> <code>{audit.subnet}</code>
      </span>
      <span>
        <strong>Interface</strong> <code>{audit.interface}</code>
      </span>
      <span>
        <strong>Gateway</strong> <code>{audit.gateway ?? "none"}</code>
      </span>
      <Badge tone={auditStatusTone(audit.status)}>{auditStatusLabel(audit.status)}</Badge>
      <Badge tone="neutral">{AUDIT_LEVEL_LABELS[audit.level]}</Badge>
      {audit.retestOf ? (
        <span className="audit-lineage">
          <strong>Retest of</strong>{" "}
          <code>{audit.retestOf}</code>
        </span>
      ) : null}
    </div>
  );
}

function FindingCard({ finding, audit }: { finding: AuditFinding; audit: AuditRecord }) {
  const device = findingForDevice(finding, audit);
  return (
    <article
      className={`audit-finding audit-finding-${finding.severity}${
        finding.status === "resolved" ? " is-resolved" : ""
      }`}
    >
      <header className="audit-finding-head">
        <div className="audit-finding-badges">
          <Badge tone={findingTone(finding.severity)}>{finding.severity}</Badge>
          <Badge tone="neutral">{confidenceLabel(finding.confidence)}</Badge>
          {finding.kev ? <Badge tone="danger">KEV</Badge> : null}
          <Badge tone="info">{exposureLabel(finding.exposure)}</Badge>
          {finding.status === "resolved" ? <Badge tone="safe">resolved</Badge> : null}
          {finding.retestOf ? <Badge tone="info">retest</Badge> : null}
        </div>
        <span className="audit-finding-device mono">
          {device ? deviceLabel(device) : UNKNOWN} · {device?.deviceClass ?? "unknown"}
        </span>
      </header>
      <h3>{finding.title}</h3>
      <p>{finding.evidence}</p>
      <footer>
        <div>
          <span className="audit-label">Remediation</span>
          <p>{finding.remediation}</p>
        </div>
        <div className="audit-finding-meta">
          <span>{finding.cve ?? "Configuration / hygiene"}</span>
          <span>{formatTimestamp(finding.firstSeen)}</span>
        </div>
      </footer>
    </article>
  );
}

function DeviceRow({
  device,
  selected,
  onToggle,
  findings,
  showIntrusive = false,
  intrusiveSelected = false,
  onToggleIntrusive,
}: {
  device: AuditDevice;
  selected: boolean;
  onToggle: () => void;
  findings: number;
  showIntrusive?: boolean;
  intrusiveSelected?: boolean;
  onToggleIntrusive?: () => void;
}) {
  return (
    <tr>
      <td>
        <input
          type="checkbox"
          aria-label={`Include ${device.ip} in checks`}
          checked={selected}
          disabled={device.isSelf}
          onChange={onToggle}
        />
      </td>
      {showIntrusive ? (
        <td className="audit-intrusive-cell">
          <input
            type="checkbox"
            aria-label={`Allow intrusive checks for ${device.ip}`}
            title={`Allow intrusive checks for ${device.ip}`}
            checked={intrusiveSelected}
            disabled={device.isSelf}
            onChange={onToggleIntrusive}
          />
        </td>
      ) : null}
      <td className="mono">{device.ip}</td>
      <td>
        <Badge tone={device.isGateway ? "accent" : device.deviceClass === "unknown" ? "neutral" : "info"}>
          {device.deviceClass}
        </Badge>
      </td>
      <td className="mono cell-wrap">{device.mac ?? UNKNOWN}</td>
      <td className="cell-wrap">{device.hostname ?? UNKNOWN}</td>
      <td className="cell-wrap">
        {device.vendor ?? UNKNOWN}
        {device.model ? ` · ${device.model}` : ""}
      </td>
      <td>
        <div className="audit-flags">
          {device.isGateway ? <Badge tone="accent">Gateway</Badge> : null}
          {device.isSelf ? <Badge tone="neutral">Audit host</Badge> : null}
          {device.fragile ? <Badge tone="warn">Fragile</Badge> : null}
          {findings > 0 ? <Badge tone="danger">{findings} findings</Badge> : null}
        </div>
      </td>
    </tr>
  );
}

function RetestPanel({ audit, controller }: { audit: AuditRecord; controller: HomeAuditController }) {
  const [attestation, setAttestation] = useState(false);
  return (
    <Section
      title="Retest"
      description="Creates a new linked audit in Review; re-run checks to compare, resolved findings are marked in the earlier audit."
      className="audit-retest-panel"
    >
      <label className="audit-attestation audit-retest-attestation">
        <input
          type="checkbox"
          checked={attestation}
          onChange={(event) => setAttestation(event.target.checked)}
        />
        <span>
          <strong>I own or administer this network and the devices I select.</strong>
        </span>
      </label>
      <div className="audit-retest-bar">
        <button
          type="button"
          className="btn btn-primary"
          disabled={!attestation || controller.retesting}
          onClick={() => {
            void controller.retest(audit.id, attestation);
          }}
        >
          <Icon name="refresh" size={14} />
          {controller.retesting ? "Creating…" : "Create retest"}
        </button>
      </div>
    </Section>
  );
}

function ResultView({
  audit,
  controller,
}: {
  audit: AuditRecord;
  controller: HomeAuditController;
}) {
  const [format, setFormat] = useState<"markdown" | "json">("markdown");
  const [redacted, setRedacted] = useState(true);
  const counts = findingCounts(audit.findings);
  const included = audit.devices.filter((device) => device.included).length;

  return (
    <>
      <AuditScopeStrip audit={audit} />
      {audit.status === "aborted-link-lost" || audit.status === "aborted-scope" ? (
        <div className="audit-abort" role="status">
          <Icon name="triangle-alert" size={16} />
          <div>
            <strong>{auditStatusLabel(audit.status)}</strong>
            <p>{audit.abortReason ?? "The audit stopped before every selected device was checked."}</p>
            <p>Partial evidence is kept. No probe was resumed automatically.</p>
          </div>
        </div>
      ) : null}
      <div className="audit-summary-grid">
        <div className="audit-stat">
          <span>Devices</span>
          <strong>{audit.devices.length}</strong>
          <small>{included} included</small>
        </div>
        <div className="audit-stat">
          <span>Findings</span>
          <strong>{audit.findings.length}</strong>
          <small>
            {counts.critical} critical · {counts.high} high · {counts.medium} medium
          </small>
        </div>
        <div className="audit-stat">
          <span>Checks</span>
          <strong>{audit.checks.length}</strong>
          <small>Curated checks</small>
        </div>
        <div className="audit-stat">
          <span>Scope</span>
          <strong className="mono">{audit.subnet}</strong>
          <small>
            {audit.interface} · {audit.gateway ?? "no gateway"}
          </small>
        </div>
      </div>

      <Section
        title="Findings"
        description="Only confirmed observations become findings. A timeout or an ambiguous banner is reported as unknown, not safe."
        actions={<Badge tone={audit.findings.length > 0 ? "danger" : "safe"}>{audit.findings.length}</Badge>}
      >
        {audit.findings.length === 0 ? (
          <EmptyState
            icon="shield"
            title="No confirmed findings"
            description="No curated check matched a vulnerable behavior. This is not proof that the network is secure; read the coverage and limits in the report."
          />
        ) : (
          <div className="audit-findings">
            {audit.findings.map((finding) => (
              <FindingCard key={finding.id} finding={finding} audit={audit} />
            ))}
          </div>
        )}
      </Section>

      {audit.status !== "review" &&
      audit.status !== "running" &&
      auditLevelShipped(audit.level) ? (
        <RetestPanel key={audit.id} audit={audit} controller={controller} />
      ) : null}

      <Section
        title="Inventory and evidence"
        description="Identity, fingerprint observations and the curated checks that ran on each device."
      >
        <div className="table-wrap">
          <table className="data-table">
            <thead>
              <tr>
                <th scope="col">IP</th>
                <th scope="col">Class</th>
                <th scope="col">Vendor / model</th>
                <th scope="col">Confidence</th>
                <th scope="col">Checks</th>
                <th scope="col">Observations</th>
              </tr>
            </thead>
            <tbody>
              {audit.devices.map((device) => {
                const checks = audit.checks.filter((check) => check.deviceId === device.id);
                const observations = audit.observations.filter(
                  (observation) => observation.deviceId === device.id,
                );
                return (
                  <tr key={device.id}>
                    <td className="mono">{device.ip}</td>
                    <td>{device.deviceClass}</td>
                    <td className="cell-wrap">
                      {device.vendor ?? UNKNOWN}
                      {device.model ? ` · ${device.model}` : ""}
                    </td>
                    <td>{confidenceLabel(device.identityConfidence)}</td>
                    <td>{checks.length}</td>
                    <td className="cell-wrap">
                      {observations.length === 0 ? (
                        <span className="muted-note">none</span>
                      ) : (
                        <details>
                          <summary>{observations.length} observations</summary>
                          <ul className="audit-observations">
                            {observations.slice(0, 20).map((observation) => (
                              <li key={observation.id}>
                                <span className="mono">
                                  {observation.protocol}/{observation.field}
                                </span>{" "}
                                {observation.value}
                              </li>
                            ))}
                          </ul>
                        </details>
                      )}
                    </td>
                  </tr>
                );
              })}
            </tbody>
          </table>
        </div>
        {audit.checks.length > 0 ? (
          <div className="table-wrap audit-check-table">
            <table className="data-table">
              <thead>
                <tr>
                  <th scope="col">Device</th>
                  <th scope="col">Entry</th>
                  <th scope="col">Result</th>
                  <th scope="col">Confidence</th>
                  <th scope="col">Reason</th>
                  <th scope="col">Requests</th>
                </tr>
              </thead>
              <tbody>
                {audit.checks.map((check) => (
                  <tr key={check.id}>
                    <td className="mono">
                      {audit.devices.find((device) => device.id === check.deviceId)?.ip ?? UNKNOWN}
                    </td>
                    <td className="mono">{check.entryId}</td>
                    <td>
                      <Badge
                        tone={
                          check.result === "vulnerable"
                            ? "danger"
                            : check.result === "safe"
                              ? "safe"
                              : "neutral"
                        }
                      >
                        {check.result}
                      </Badge>
                    </td>
                    <td>{confidenceLabel(check.confidence)}</td>
                    <td className="mono cell-wrap">{check.reason}</td>
                    <td>{check.evidence.requestsSent}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        ) : null}
      </Section>

      <Section
        title="Report"
        description="Markdown or JSON. The share export omits MAC addresses, hostnames, serial numbers and UPnP friendly names by default."
        actions={<Badge tone={redacted ? "safe" : "warn"}>{redacted ? "Share-safe" : "Local identifiers"}</Badge>}
      >
        <div className="audit-report-controls">
          <label>
            Format
            <select
              value={format}
              onChange={(event) => setFormat(event.target.value as "markdown" | "json")}
            >
              <option value="markdown">Markdown</option>
              <option value="json">JSON</option>
            </select>
          </label>
          <label className="audit-checkbox">
            <input
              type="checkbox"
              checked={redacted}
              onChange={(event) => setRedacted(event.target.checked)}
            />
            Redact MAC, hostname, serial and friendly names
          </label>
          <button
            type="button"
            className="btn btn-primary"
            disabled={controller.reporting}
            onClick={() => {
              void controller.generateReport(format, redacted);
            }}
          >
            <Icon name="hard-drive" size={14} />
            {controller.reporting ? "Writing…" : "Generate report"}
          </button>
        </div>
        {controller.report ? (
          <div className="audit-report-preview">
            <p className="muted-note">
              Written to <code>{controller.report.path}</code>
            </p>
            <pre>{controller.report.content}</pre>
          </div>
        ) : null}
      </Section>
    </>
  );
}

function ReviewView({
  audit,
  controller,
}: {
  audit: AuditRecord;
  controller: HomeAuditController;
}) {
  const intrusive = audit.level === "intrusive";
  const intrusiveSelected = intrusive
    ? intrusiveCount(controller.intrusiveDevices, controller.selectedDevices)
    : 0;
  return (
    <>
      <AuditScopeStrip audit={audit} />
      <Section
        title="Review the inventory"
        description="Unknown devices stay passive until selected. The audit host is inventoried but never checked. Gateway and known devices are selected by default."
        actions={
          <div className="audit-inline-actions">
            <button type="button" className="btn btn-sm" onClick={controller.selectKnownDevices}>
              Select known
            </button>
            <button type="button" className="btn btn-sm" onClick={controller.selectAllDevices}>
              Select all except host
            </button>
          </div>
        }
      >
        {intrusive ? (
          <div className="audit-intrusive-note" role="note">
            <Icon name="triangle-alert" size={16} />
            <div>
              <strong>Intrusive checks are opt-in per device</strong>
              <p>
                {intrusiveSelected} of {controller.selectedDevices.size} selected{" "}
                {controller.selectedDevices.size === 1 ? "device is" : "devices are"} marked Intrusive.
                Intrusive variants run only on devices marked Intrusive, one at a time. Responses are
                hashed and discarded; no credential attempt or configuration change is sent.
              </p>
            </div>
          </div>
        ) : null}
        <div className="table-wrap">
          <table className="data-table audit-device-table">
            <thead>
              <tr>
                <th scope="col">Include</th>
                {intrusive ? (
                  <th scope="col" className="audit-intrusive-cell">
                    Intrusive
                  </th>
                ) : null}
                <th scope="col">IP</th>
                <th scope="col">Class</th>
                <th scope="col">MAC</th>
                <th scope="col">Hostname</th>
                <th scope="col">Vendor / model</th>
                <th scope="col">Flags</th>
              </tr>
            </thead>
            <tbody>
              {audit.devices.map((device) => (
                <DeviceRow
                  key={device.id}
                  device={device}
                  selected={controller.selectedDevices.has(device.id)}
                  onToggle={() => controller.toggleDevice(device.id)}
                  findings={0}
                  showIntrusive={intrusive}
                  intrusiveSelected={intrusive ? controller.intrusiveDevices.has(device.id) : false}
                  onToggleIntrusive={intrusive ? () => controller.toggleIntrusive(device.id) : undefined}
                />
              ))}
            </tbody>
          </table>
        </div>
        <div className="audit-run-bar">
          <p className="muted-note">
            {intrusive
              ? "One check per matching entry, at most two hosts at a time, one stream per host. Intrusive variants run only on marked devices, one at a time; responses are hashed and discarded. No credential attempt, POST, configuration change or redirect is sent."
              : "One safe check per matching entry, at most two hosts at a time, one stream per host. No POST, credential, configuration change or redirect is sent."}
          </p>
          <button
            type="button"
            className="btn btn-primary"
            disabled={controller.scanning || controller.selectedDevices.size === 0}
            onClick={() => {
              void controller.scan();
            }}
          >
            <Icon name={intrusive ? "triangle-alert" : "shield"} size={14} />
            {controller.scanning ? "Checking…" : intrusive ? "Run intrusive checks" : "Run safe checks"}
          </button>
        </div>
      </Section>
    </>
  );
}

function ScopeView({
  controller,
  safetyMode,
  projectId,
  projectName,
}: {
  controller: HomeAuditController;
  safetyMode: SafetyMode;
  projectId: string;
  projectName: string;
}) {
  const candidates = controller.scopeView?.candidates ?? [];
  const selected = candidates.find((candidate) => candidate.subnet === controller.selectedSubnet);
  const startDisabled =
    controller.starting || !selected || !selected.valid || !controller.attestation;

  return (
    <>
      <Section
        title="Scope"
        description="One private IPv4 subnet on an up interface, with the default gateway inside it. The guard re-resolves the subnet before every scan."
        actions={
          <button
            type="button"
            className="btn btn-sm"
            onClick={() => {
              void controller.open(projectId);
            }}
            disabled={controller.scopeLoading}
          >
            <Icon name="refresh" size={13} />
            {controller.scopeLoading ? "Detecting…" : "Refresh scope"}
          </button>
        }
      >
        {candidates.length === 0 ? (
          <EmptyState
            icon="network"
            title="No private subnet found"
            description="Connect the host to the network you administer. The audit accepts RFC1918 /24 or narrower; loopback, VPN, CGNAT, link-local and public ranges are rejected."
          />
        ) : (
          <div className="audit-candidates">
            {candidates.map((candidate) => (
              <label
                key={`${candidate.interface}-${candidate.subnet}`}
                className={`audit-candidate${candidate.valid ? "" : " is-invalid"}${
                  controller.selectedSubnet === candidate.subnet ? " is-selected" : ""
                }`}
              >
                <input
                  type="radio"
                  name="audit-subnet"
                  value={candidate.subnet}
                  checked={controller.selectedSubnet === candidate.subnet}
                  disabled={!candidate.valid}
                  onChange={() => controller.selectSubnet(candidate.subnet)}
                />
                <div className="audit-candidate-main">
                  <div className="audit-candidate-head">
                    <strong className="mono">{candidate.subnet}</strong>
                    <Badge tone={candidate.valid ? "safe" : "danger"}>
                      {candidate.valid ? "Valid" : "Rejected"}
                    </Badge>
                    {candidate.isDefault ? <Badge tone="accent">Default route</Badge> : null}
                  </div>
                  <p className="mono">
                    {candidate.interface} · {candidate.address} · gateway{" "}
                    {candidate.gateway ?? "none"}
                  </p>
                  {candidate.reason ? <p className="audit-candidate-reason">{candidate.reason}</p> : null}
                </div>
              </label>
            ))}
          </div>
        )}
        {controller.scopeView?.notes.length ? (
          <ul className="audit-notes">
            {controller.scopeView.notes.map((note) => (
              <li key={note}>{note}</li>
            ))}
          </ul>
        ) : null}
      </Section>

      <Section
        title="Level and authorization"
        description="The audit level is a recipe bounded by the global Safety Mode. It can be lower than the mode, never higher."
      >
        <div className="audit-level-grid" role="radiogroup" aria-label="Audit level">
          {AUDIT_LEVELS.map((level) => {
            const allowed = auditLevelAllowed(level, safetyMode);
            const shipped = auditLevelShipped(level);
            const disabled = !allowed || !shipped;
            return (
              <label
                key={level}
                className={`audit-level${controller.level === level ? " is-selected" : ""}${
                  disabled ? " is-disabled" : ""
                }`}
              >
                <input
                  type="radio"
                  name="audit-level"
                  value={level}
                  checked={controller.level === level}
                  disabled={disabled}
                  onChange={() => controller.selectLevel(level)}
                />
                <div>
                  <div className="audit-level-head">
                    <strong>{AUDIT_LEVEL_LABELS[level]}</strong>
                    {!allowed ? <Badge tone="warn">Above Safety Mode</Badge> : null}
                    {!shipped ? <Badge tone="neutral">Not shipped</Badge> : null}
                  </div>
                  <p>{AUDIT_LEVEL_DESCRIPTIONS[level]}</p>
                  {!allowed ? (
                    <p className="muted-note">
                      Raise the global Safety Mode in Settings to unlock this level.
                    </p>
                  ) : null}
                </div>
              </label>
            );
          })}
        </div>
        <label className="audit-attestation">
          <input
            type="checkbox"
            checked={controller.attestation}
            onChange={(event) => controller.setAttestation(event.target.checked)}
          />
          <span>
            <strong>I own or administer this network and the devices I select.</strong> This is a scope
            declaration recorded with the audit; it is not legal advice and it does not unlock content.
          </span>
        </label>
        <div className="audit-start-bar">
          <div>
            <p className="audit-start-scope">
              Project: <strong>{projectName}</strong> · Scope:{" "}
              <code>{selected?.subnet ?? "choose a subnet"}</code>
            </p>
            <p className="muted-note">
              {controller.level === "intrusive"
                ? "Safe checks run on selected devices. Reviewed intrusive variants run only on devices you mark in the review step. No destructive content is shipped."
                : "Safe, read-only fingerprints, checks and configuration findings run on selected devices. Unknown devices stay passive until you select them in the review step."}
            </p>
          </div>
          <button
            type="button"
            className="btn btn-primary"
            disabled={startDisabled}
            onClick={() => {
              void controller.start(projectId);
            }}
          >
            <Icon name="search" size={14} />
            {controller.starting ? "Discovering…" : "Discover devices"}
          </button>
        </div>
      </Section>

      <Section
        title="Recent audits"
        description="Audits stay in the local project until deleted. Findings are never auto-deleted."
      >
        {controller.audits.length === 0 ? (
          <p className="muted-note">No saved audits in this project.</p>
        ) : (
          <ul className="audit-history">
            {controller.audits.map((audit) => (
              <li key={audit.id}>
                <div className="audit-history-main">
                  <div className="audit-history-head">
                    <code>{audit.subnet}</code>
                    <Badge tone={auditStatusTone(audit.status)}>{auditStatusLabel(audit.status)}</Badge>
                    <Badge tone="neutral">{AUDIT_LEVEL_LABELS[audit.level]}</Badge>
                    {audit.retestOf ? <Badge tone="info">Retest</Badge> : null}
                  </div>
                  <p className="muted-note">
                    {audit.deviceCount} devices · {audit.findingCount} findings ·{" "}
                    {formatTimestamp(audit.startedAt)}
                  </p>
                </div>
                <div className="audit-inline-actions">
                  <button
                    type="button"
                    className="btn btn-sm"
                    onClick={() => {
                      void controller.selectAudit(audit.id);
                    }}
                  >
                    Open
                  </button>
                  <button
                    type="button"
                    className="btn btn-sm audit-delete"
                    onClick={() => {
                      void controller.deleteAudit(audit.id);
                    }}
                  >
                    Delete
                  </button>
                </div>
              </li>
            ))}
          </ul>
        )}
      </Section>
    </>
  );
}

export function HomeAuditPage({
  controller,
  safetyMode,
  projectId,
  projectName,
  onBack,
}: HomeAuditPageProps) {
  const activeAudit = controller.activeAudit;
  return (
    <div className="page audit-page">
      <PageHeader
        eyebrow="Project-scoped preset"
        title="Home audit"
        description="A guided, evidence-first inventory of the private network you administer. Safe discovery and curated checks, with intrusive variants only on devices you explicitly mark; no attack-all and no configuration changes."
        actions={
          <>
            <button type="button" className="btn" onClick={onBack}>
              <Icon name="arrow-right" size={14} className="audit-back-icon" />
              Back to Toolbox
            </button>
            {activeAudit ? (
              <button
                type="button"
                className="btn"
                onClick={() => {
                  controller.reset();
                  void controller.open(projectId);
                }}
              >
                <Icon name="plus" size={14} />
                New audit
              </button>
            ) : null}
          </>
        }
      />
      {controller.error ? (
        <ErrorBanner
          title="Home audit"
          message={controller.error}
          onDismiss={() => {
            controller.reset();
            void controller.open(projectId);
          }}
        />
      ) : null}
      {controller.notice ? (
        <div className="audit-notice" role="status">
          <Icon name="circle-check" size={15} />
          <span>{controller.notice}</span>
        </div>
      ) : null}
      {activeAudit ? (
        activeAudit.status === "review" || activeAudit.status === "running" ? (
          <ReviewView key={activeAudit.id} audit={activeAudit} controller={controller} />
        ) : (
          <ResultView key={activeAudit.id} audit={activeAudit} controller={controller} />
        )
      ) : (
        <ScopeView
          controller={controller}
          safetyMode={safetyMode}
          projectId={projectId}
          projectName={projectName}
        />
      )}
    </div>
  );
}
