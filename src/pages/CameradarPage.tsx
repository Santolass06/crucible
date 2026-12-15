import { useState, type FormEvent } from "react";
import { Badge } from "../components/Badge";
import { EmptyState } from "../components/EmptyState";
import { ErrorBanner } from "../components/ErrorBanner";
import { Icon } from "../components/Icon";
import { PageHeader } from "../components/PageHeader";
import { Section } from "../components/Section";
import { validateCameradarTarget } from "../features/cameradar/model";
import type { CameradarController } from "../features/cameradar/useCameradar";
import "./tools.css";

type CameradarPageProps = {
  controller: CameradarController;
  projectId: string;
  projectName: string;
  onBack: () => void;
};

export function CameradarPage({ controller, projectId, projectName, onBack }: CameradarPageProps) {
  const [target, setTarget] = useState("127.0.0.1");
  const [formError, setFormError] = useState("");
  const [exportFormat, setExportFormat] = useState<"markdown" | "json">("markdown");
  const [redacted, setRedacted] = useState(true);
  const busy = controller.planning || controller.running || controller.cancelling;

  function cleanTarget(): string | null {
    const error = validateCameradarTarget(target);
    if (error) {
      setFormError(error);
      return null;
    }
    setFormError("");
    return target.trim();
  }

  function handlePreview(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (busy) return;
    const clean = cleanTarget();
    if (!clean) return;
    void controller.planNow(clean);
  }

  function handleRun() {
    if (busy) return;
    const clean = cleanTarget();
    if (!clean) return;
    void controller.run(clean, projectId);
  }

  return (
    <div className="page tools-page cameradar-page">
      <PageHeader
        eyebrow="Camera discovery"
        title="Cameradar"
        description="Run Cameradar against one host, parse its plain output for RTSP cameras and credentials, and export a private Markdown or JSON report. Cameradar is an external tool; the global Safety Mode does not gate external tools."
        actions={
          <button type="button" className="btn" onClick={onBack}>
            <Icon name="arrow-right" size={14} className="arsenal-back-icon" />
            Back
          </button>
        }
      />

      {controller.error ? <ErrorBanner title="Cameradar failed" message={controller.error} /> : null}
      {controller.notice ? (
        <div className="notice" role="status">
          <Icon name="info" size={14} />
          <span>{controller.notice}</span>
        </div>
      ) : null}

      <Section
        title="Cameradar scan"
        description="One IPv4 address or hostname. Planned argv: --targets <host> --ui plain. RTSP userinfo is stripped before cameras are stored or shown."
        actions={
          <Badge tone="info" icon="search">
            RTSP cameras
          </Badge>
        }
      >
        <form className="tool-form-grid" onSubmit={handlePreview} noValidate>
          <div className="field field-wide">
            <label htmlFor="cameradar-target">Target</label>
            <input
              id="cameradar-target"
              className="input mono"
              value={target}
              onChange={(event) => {
                setTarget(event.target.value);
                if (formError) setFormError("");
              }}
              placeholder="192.168.1.20"
              autoComplete="off"
              autoCapitalize="off"
              spellCheck={false}
            />
            {formError ? (
              <p className="form-error" role="alert">
                {formError}
              </p>
            ) : null}
            <p className="muted-note">
              Project context: {projectName}. Use only on cameras you own or are authorized to test.
            </p>
          </div>
          <div className="tool-actions field-wide">
            <button type="submit" className="btn" disabled={busy}>
              <Icon
                name={controller.planning ? "refresh" : "search"}
                size={14}
                className={controller.planning ? "arsenal-spin" : undefined}
              />
              Preview plan
            </button>
            <button type="button" className="btn btn-primary" onClick={handleRun} disabled={busy}>
              <Icon name="search" size={14} />
              {controller.running ? "Running…" : "Run Cameradar"}
            </button>
            <button
              type="button"
              className="btn"
              onClick={() => {
                void controller.cancel();
              }}
              disabled={!controller.running || controller.cancelling}
            >
              <Icon name="x" size={14} />
              {controller.cancelling ? "Cancelling…" : "Cancel job"}
            </button>
            <button type="button" className="btn" onClick={() => controller.reset()} disabled={busy}>
              Clear
            </button>
          </div>
        </form>

        {controller.plan ? (
          <div className="tool-plan tool-result" role="status">
            <div className="tool-plan-head">
              <Badge tone="info" icon="terminal">
                Planned command
              </Badge>
              <span className="muted-note">{controller.plan.target}</span>
            </div>
            <code className="mono tool-command">
              cameradar {controller.plan.args.join(" ")}
            </code>
          </div>
        ) : null}
      </Section>

      <Section
        title="Parsed output"
        description="Cameras and credentials parsed from the plain-output job log. Export redacts usernames and passwords by default."
        actions={
          <Badge tone={controller.report ? "accent" : "neutral"}>
            {controller.report
              ? `${controller.report.cameras.length} cameras · ${controller.report.credentials.length} credentials`
              : "No scan parsed"}
          </Badge>
        }
      >
        {controller.report ? (
          <>
            <div className="tool-meta">
              <strong>Cameras</strong>
              {controller.report.cameras.length === 0 ? (
                <span className="muted-note">None parsed.</span>
              ) : (
                controller.report.cameras.map((camera) => (
                  <code className="mono" key={camera}>
                    {camera}
                  </code>
                ))
              )}
            </div>
            {controller.report.credentials.length > 0 ? (
              <div className="table-wrap tool-result">
                <table className="data-table" aria-label="Cameradar credentials">
                  <thead>
                    <tr>
                      <th scope="col">Camera</th>
                      <th scope="col">Username</th>
                      <th scope="col">Password</th>
                    </tr>
                  </thead>
                  <tbody>
                    {controller.report.credentials.map((credential, index) => (
                      <tr key={`${credential.camera ?? "unknown"}:${credential.username}:${index}`}>
                        <td data-label="Camera" className="mono cell-wrap">
                          {credential.camera ?? "unknown"}
                        </td>
                        <td data-label="Username" className="mono">
                          {credential.username}
                        </td>
                        <td data-label="Password" className="mono">
                          {credential.password}
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            ) : (
              <p className="muted-note tool-result">No credentials were parsed.</p>
            )}
          </>
        ) : (
          <EmptyState
            icon="search"
            title={controller.running ? "Cameradar is running…" : "No parsed result"}
            description={
              controller.running
                ? "Cameras and credentials appear when the job exits."
                : "Preview a plan or run Cameradar when installed. Fixtures cover plain-output parsing and redacted export."
            }
          />
        )}

        <div className="tool-result">
          <h3 className="section-subtitle">Export</h3>
          <div className="tool-inline-form">
            <div className="field">
              <label htmlFor="cameradar-format">Format</label>
              <select
                id="cameradar-format"
                className="input"
                value={exportFormat}
                onChange={(event) => setExportFormat(event.target.value as "markdown" | "json")}
              >
                <option value="markdown">Markdown</option>
                <option value="json">JSON</option>
              </select>
            </div>
            <label className="tool-check">
              <input
                type="checkbox"
                checked={redacted}
                onChange={(event) => setRedacted(event.target.checked)}
              />
              <span>Redact usernames and passwords</span>
            </label>
            <button
              type="button"
              className="btn btn-primary"
              onClick={() => {
                void controller.exportNow(exportFormat, redacted);
              }}
              disabled={!controller.report || controller.exporting}
            >
              <Icon name="hard-drive" size={14} />
              {controller.exporting ? "Exporting…" : "Export report"}
            </button>
          </div>
          {controller.exported ? (
            <div className="tool-plan tool-result" role="status">
              <div className="tool-plan-head">
                <Badge tone={controller.exported.redacted ? "safe" : "warn"} icon="check">
                  {controller.exported.redacted ? "Redacted export" : "Local export"}
                </Badge>
                <code className="mono">{controller.exported.path}</code>
              </div>
              <pre className="tool-preview">{controller.exported.content}</pre>
            </div>
          ) : null}
        </div>
      </Section>
    </div>
  );
}
