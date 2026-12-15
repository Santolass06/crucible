import { useState } from "react";
import { Badge } from "../components/Badge";
import { EmptyState } from "../components/EmptyState";
import { ErrorBanner } from "../components/ErrorBanner";
import { Icon } from "../components/Icon";
import { PageHeader } from "../components/PageHeader";
import { Section } from "../components/Section";
import { reportSummary, shortDigest } from "../features/reports/model";
import type { ReportsController } from "../features/reports/useReports";
import "./tools.css";

type ReportsPageProps = {
  controller: ReportsController;
  projectId: string;
  projectName: string;
  onBack: () => void;
};

export function ReportsPage({ controller, projectId, projectName, onBack }: ReportsPageProps) {
  const [format, setFormat] = useState<"markdown" | "json">("markdown");
  const [redacted, setRedacted] = useState(true);
  const report = controller.report;

  return (
    <div className="page tools-page reports-page">
      <PageHeader
        eyebrow="Evidence bundle"
        title="Project reports"
        description="Build a Markdown or JSON evidence bundle from stored project data: jobs and log hashes, CVE runs, audit findings, handshakes and Arsenal runs. Reports never run a tool or upload anything."
        actions={
          <button type="button" className="btn" onClick={onBack}>
            <Icon name="arrow-right" size={14} className="arsenal-back-icon" />
            Back
          </button>
        }
      />

      {controller.error ? <ErrorBanner title="Report build failed" message={controller.error} /> : null}
      {controller.notice ? (
        <div className="notice" role="status">
          <Icon name="info" size={14} />
          <span>{controller.notice}</span>
        </div>
      ) : null}

      <Section
        title="Generate report"
        description="Redaction is on by default for share exports. Local reports keep stored evidence but stay private 0600 files."
        actions={
          <Badge tone={redacted ? "safe" : "warn"} icon="shield">
            {redacted ? "Redacted share export" : "Local unredacted"}
          </Badge>
        }
      >
        <div className="tool-form-grid">
          <div className="field">
            <label htmlFor="report-format">Format</label>
            <select
              id="report-format"
              className="input"
              value={format}
              onChange={(event) => setFormat(event.target.value as "markdown" | "json")}
            >
              <option value="markdown">Markdown</option>
              <option value="json">JSON</option>
            </select>
          </div>
          <div className="field">
            <label>Project</label>
            <p className="mono">
              {projectName} ({projectId})
            </p>
          </div>
          <div className="field field-wide">
            <label className="tool-check">
              <input
                type="checkbox"
                checked={redacted}
                onChange={(event) => setRedacted(event.target.checked)}
              />
              <span>Redact handshake passphrases, SSIDs, BSSIDs and secret argv values</span>
            </label>
            <p className="muted-note">
              Redaction removes stored secrets from the rendered report and masks handshake
              identifiers. Local unredacted reports include the stored evidence and remain private
              files.
            </p>
          </div>
          <div className="tool-actions field-wide">
            <button
              type="button"
              className="btn btn-primary"
              onClick={() => {
                void controller.build(projectId, format, redacted);
              }}
              disabled={controller.building}
            >
              <Icon
                name={controller.building ? "refresh" : "hard-drive"}
                size={14}
                className={controller.building ? "arsenal-spin" : undefined}
              />
              {controller.building ? "Building…" : "Build report"}
            </button>
            <button type="button" className="btn" onClick={() => controller.clear()} disabled={controller.building}>
              Clear
            </button>
          </div>
        </div>
      </Section>

      <Section
        title="Report preview"
        description="The saved report content and its evidence manifest."
        actions={
          <Badge tone={report ? "accent" : "neutral"}>
            {report ? `${report.evidenceCount} evidence items` : "No report yet"}
          </Badge>
        }
      >
        {report ? (
          <>
            <dl className="tool-kv">
              <dt>Summary</dt>
              <dd>{reportSummary(report)}</dd>
              <dt>Path</dt>
              <dd>
                <code className="mono">{report.path}</code>
              </dd>
              <dt>SHA-256</dt>
              <dd>
                <code className="mono" title={report.sha256}>
                  {shortDigest(report.sha256)}
                </code>
              </dd>
            </dl>
            <pre className="tool-preview tool-result" aria-label="Report content">
              {report.content}
            </pre>
          </>
        ) : (
          <EmptyState
            icon="hard-drive"
            title="No report generated"
            description="Choose Markdown or JSON, keep redaction on for sharing, and build the report for the active project."
          />
        )}
      </Section>
    </div>
  );
}
