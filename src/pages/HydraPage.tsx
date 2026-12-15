import { useState, type FormEvent } from "react";
import { Badge } from "../components/Badge";
import { EmptyState } from "../components/EmptyState";
import { ErrorBanner } from "../components/ErrorBanner";
import { Icon } from "../components/Icon";
import { PageHeader } from "../components/PageHeader";
import { Section } from "../components/Section";
import {
  redactHydraArgs,
  serviceById,
  validateHydraPassword,
  validateHydraPort,
  validateHydraTarget,
  validateHydraTasks,
  validateHydraUsername,
} from "../features/hydra/model";
import type { HydraController } from "../features/hydra/useHydra";
import type { HydraRequest } from "../platform/api";
import "./tools.css";

type HydraPageProps = {
  controller: HydraController;
  projectId: string;
  projectName: string;
  onBack: () => void;
};

export function HydraPage({ controller, projectId, projectName, onBack }: HydraPageProps) {
  const [target, setTarget] = useState("127.0.0.1");
  const [service, setService] = useState("ssh");
  const [port, setPort] = useState("");
  const [username, setUsername] = useState("");
  const [userlistId, setUserlistId] = useState("");
  const [password, setPassword] = useState("");
  const [wordlistId, setWordlistId] = useState("");
  const [tasks, setTasks] = useState("4");
  const [formError, setFormError] = useState("");

  const selectedService = serviceById(controller.services, service);
  const busy = controller.planning || controller.running || controller.cancelling;

  function buildRequest(): HydraRequest | null {
    const targetError = validateHydraTarget(target);
    if (targetError) {
      setFormError(targetError);
      return null;
    }
    if (!selectedService) {
      setFormError("Choose a supported service.");
      return null;
    }
    const portError = validateHydraPort(port);
    if (portError) {
      setFormError(portError);
      return null;
    }
    const trimmedUser = username.trim();
    const hasUser = trimmedUser.length > 0;
    const hasUserList = userlistId.length > 0;
    if (hasUser && hasUserList) {
      setFormError("Choose either a username or a username list, not both.");
      return null;
    }
    if (!hasUser && !hasUserList) {
      setFormError("Enter a username or choose a username list.");
      return null;
    }
    if (hasUser) {
      const userError = validateHydraUsername(trimmedUser);
      if (userError) {
        setFormError(userError);
        return null;
      }
    }
    const hasPassword = password.length > 0;
    const hasWordlist = wordlistId.length > 0;
    if (hasPassword && hasWordlist) {
      setFormError("Choose either a password or a password list, not both.");
      return null;
    }
    if (!hasPassword && !hasWordlist) {
      setFormError("Enter a password or choose a password list.");
      return null;
    }
    if (hasPassword) {
      const passwordError = validateHydraPassword(password);
      if (passwordError) {
        setFormError(passwordError);
        return null;
      }
    }
    const taskError = validateHydraTasks(tasks);
    if (taskError) {
      setFormError(taskError);
      return null;
    }
    setFormError("");
    return {
      target: target.trim(),
      service: selectedService.id,
      port: port.trim() ? Number(port.trim()) : null,
      username: hasUser ? trimmedUser : null,
      userlistId: hasUserList ? userlistId : null,
      password: hasPassword ? password : null,
      wordlistId: hasWordlist ? wordlistId : null,
      tasks: Number(tasks.trim()),
      timeoutMs: 300000,
    };
  }

  function handlePreview(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (busy) return;
    const request = buildRequest();
    if (!request) return;
    void controller.planNow(request);
  }

  function handleRun() {
    if (busy) return;
    const request = buildRequest();
    if (!request) return;
    void controller.run(request, projectId);
  }

  return (
    <div className="page tools-page hydra-page">
      <PageHeader
        eyebrow="Credential testing"
        title="Hydra"
        description="Build a bounded Hydra command from validated fields. Hydra is an external tool run from the Toolbox; the global Safety Mode does not gate external tools, so test only systems you own or are authorized to test."
        actions={
          <button type="button" className="btn" onClick={onBack}>
            <Icon name="arrow-right" size={14} className="arsenal-back-icon" />
            Back
          </button>
        }
      />

      {controller.error ? <ErrorBanner title="Hydra failed" message={controller.error} /> : null}
      {controller.notice ? (
        <div className="notice" role="status">
          <Icon name="info" size={14} />
          <span>{controller.notice}</span>
        </div>
      ) : null}

      <Section
        title="Hydra dialog"
        description="Service allowlist, host validation, single username/password or private wordlists. The runner passes argv directly and never uses a shell."
        actions={
          <Badge tone="warn" icon="key">
            Credential testing
          </Badge>
        }
      >
        <form className="tool-form-grid" onSubmit={handlePreview} noValidate>
          <div className="field">
            <label htmlFor="hydra-target">Target</label>
            <input
              id="hydra-target"
              className="input mono"
              value={target}
              onChange={(event) => {
                setTarget(event.target.value);
                if (formError) setFormError("");
              }}
              placeholder="192.168.1.10"
              autoComplete="off"
              autoCapitalize="off"
              spellCheck={false}
            />
          </div>
          <div className="field">
            <label htmlFor="hydra-service">Service</label>
            <select
              id="hydra-service"
              className="input"
              value={service}
              onChange={(event) => setService(event.target.value)}
            >
              {controller.services.length === 0 ? <option value="ssh">SSH</option> : null}
              {controller.services.map((item) => (
                <option key={item.id} value={item.id}>
                  {item.label} ({item.id})
                </option>
              ))}
            </select>
          </div>
          <div className="field">
            <label htmlFor="hydra-port">Port (optional)</label>
            <input
              id="hydra-port"
              className="input mono"
              value={port}
              onChange={(event) => {
                setPort(event.target.value);
                if (formError) setFormError("");
              }}
              placeholder={selectedService ? String(selectedService.defaultPort) : "22"}
              inputMode="numeric"
              autoComplete="off"
            />
          </div>
          <div className="field">
            <label htmlFor="hydra-tasks">Tasks</label>
            <input
              id="hydra-tasks"
              className="input mono"
              value={tasks}
              onChange={(event) => setTasks(event.target.value)}
              inputMode="numeric"
              autoComplete="off"
            />
          </div>
          <div className="field">
            <label htmlFor="hydra-username">Username</label>
            <input
              id="hydra-username"
              className="input mono"
              value={username}
              onChange={(event) => setUsername(event.target.value)}
              placeholder="admin"
              autoComplete="off"
              autoCapitalize="off"
              spellCheck={false}
            />
          </div>
          <div className="field">
            <label htmlFor="hydra-userlist">Or username list</label>
            <select
              id="hydra-userlist"
              className="input"
              value={userlistId}
              onChange={(event) => setUserlistId(event.target.value)}
            >
              <option value="">None</option>
              {controller.wordlists.map((item) => (
                <option key={item.id} value={item.id}>
                  {item.name} ({item.lineCount} lines)
                </option>
              ))}
            </select>
          </div>
          <div className="field">
            <label htmlFor="hydra-password">Password</label>
            <input
              id="hydra-password"
              className="input mono"
              type="password"
              value={password}
              onChange={(event) => setPassword(event.target.value)}
              autoComplete="off"
              spellCheck={false}
            />
          </div>
          <div className="field">
            <label htmlFor="hydra-wordlist">Or password list</label>
            <select
              id="hydra-wordlist"
              className="input"
              value={wordlistId}
              onChange={(event) => setWordlistId(event.target.value)}
            >
              <option value="">None</option>
              {controller.wordlists.map((item) => (
                <option key={item.id} value={item.id}>
                  {item.name} ({item.lineCount} lines)
                </option>
              ))}
            </select>
          </div>
          <div className="field field-wide">
            <p className="muted-note">
              Project context: {projectName}. Preview shows the resolved argv with any single
              password redacted; project reports redact Hydra credentials by default.
            </p>
            {formError ? (
              <p className="form-error" role="alert">
                {formError}
              </p>
            ) : null}
          </div>
          <div className="tool-actions field-wide">
            <button type="submit" className="btn" disabled={busy}>
              <Icon name={controller.planning ? "refresh" : "search"} size={14} className={controller.planning ? "arsenal-spin" : undefined} />
              Preview plan
            </button>
            <button
              type="button"
              className="btn btn-primary"
              onClick={handleRun}
              disabled={busy}
            >
              <Icon name="key" size={14} />
              {controller.running ? "Running…" : "Run Hydra"}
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
            <button
              type="button"
              className="btn"
              onClick={() => controller.reset()}
              disabled={busy}
            >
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
              <span className="muted-note">
                {controller.plan.target}:{controller.plan.port} · {controller.plan.tasks} tasks
              </span>
            </div>
            <code className="mono tool-command">
              hydra {redactHydraArgs(controller.plan.args).join(" ")}
            </code>
          </div>
        ) : null}
      </Section>

      <Section
        title="Parsed findings"
        description="Parsed from the Hydra job stdout. Local evidence only; project reports hash the job log and redact secret argv values."
        actions={<Badge tone={controller.findings.length > 0 ? "warn" : "neutral"}>{controller.findings.length} found</Badge>}
      >
        {controller.findings.length > 0 ? (
          <div className="table-wrap">
            <table className="data-table" aria-label="Hydra findings">
              <thead>
                <tr>
                  <th scope="col">Service</th>
                  <th scope="col">Host</th>
                  <th scope="col">Port</th>
                  <th scope="col">Login</th>
                  <th scope="col">Password</th>
                </tr>
              </thead>
              <tbody>
                {controller.findings.map((finding, index) => (
                  <tr key={`${finding.service}:${finding.host}:${finding.port}:${finding.login}:${index}`}>
                    <td data-label="Service">{finding.service}</td>
                    <td data-label="Host" className="mono">
                      {finding.host}
                    </td>
                    <td data-label="Port" className="mono">
                      {finding.port}
                    </td>
                    <td data-label="Login" className="mono">
                      {finding.login}
                    </td>
                    <td data-label="Password" className="mono">
                      {finding.password}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        ) : (
          <EmptyState
            icon="key"
            title={controller.running ? "Hydra is running…" : "No parsed credentials"}
            description={
              controller.running
                ? "Findings appear when the job exits and its stdout is parsed."
                : "Preview a plan or run Hydra when the package is installed; fake-output runner tests and the parser are covered by the gate."
            }
          />
        )}
      </Section>
    </div>
  );
}
