import { useRef, useState, type FormEvent } from "react";
import { Badge } from "../components/Badge";
import { EmptyState } from "../components/EmptyState";
import { ErrorBanner } from "../components/ErrorBanner";
import { Icon } from "../components/Icon";
import { PageHeader } from "../components/PageHeader";
import { Section } from "../components/Section";
import {
  filterModules,
  formatMsfvenomCommand,
  moduleRankLabel,
  MSF_LAB_NOTE,
  MSF_MODULE_WARNING,
  MSF_PRESET_NOTE,
  MSF_RAW_CONSOLE_NOTE,
  MSF_SAFETY_NOTE,
  payloadStatusLabel,
  presetText,
  sessionInteractCommand,
  validateLhost,
  validateLport,
  validateMsfLabTargetHost,
  validateMsfLabTargetPort,
} from "../features/msf/model";
import type { MetasploitController, MsfProfile } from "../features/msf/useMetasploit";
import { useTerminalSession } from "../platform/terminal-effects";
import type { MsfModuleRecord, MsfPayloadRecord, MsfvenomRequest } from "../platform/api";
import "@xterm/xterm/css/xterm.css";
import "./terminal.css";
import "./metasploit.css";

type MetasploitPageProps = {
  controller: MetasploitController;
  projectId: string;
  projectName: string;
  profile: MsfProfile;
  onProfileChange: (profile: MsfProfile) => void;
  onBack: () => void;
};

type ConsoleViewProps = {
  sessionId: string;
  onData?: (chunk: Uint8Array) => void;
  onExit?: (code: number) => void;
  onError: (message: string) => void;
};

function decodeChunks(chunks: Uint8Array[]): string {
  const length = chunks.reduce((total, chunk) => total + chunk.length, 0);
  const bytes = new Uint8Array(length);
  let offset = 0;
  for (const chunk of chunks) {
    bytes.set(chunk, offset);
    offset += chunk.length;
  }
  return new TextDecoder().decode(bytes);
}

function MsfConsoleView({ sessionId, onData, onExit, onError }: ConsoleViewProps) {
  const [container, setContainer] = useState<HTMLDivElement | null>(null);
  useTerminalSession({
    sessionId,
    container,
    active: true,
    onExit: (code) => onExit?.(code),
    onError,
    onReady: () => undefined,
    onData,
  });
  return <div className="terminal-xterm msf-xterm" ref={setContainer} />;
}

function shortHash(hash: string | null): string {
  if (!hash) return "—";
  return hash.length > 16 ? `${hash.slice(0, 16)}…` : hash;
}

function payloadOptionLabel(record: MsfPayloadRecord): string {
  return `${record.payload} · ${record.format} · ${record.lhost ? `${record.lhost}:` : ""}${record.lport}`;
}

function installedModuleLabel(module: MsfModuleRecord): string {
  return `${module.kind} · ${module.relativePath}`;
}

async function copyText(text: string): Promise<string> {
  if (!navigator.clipboard?.writeText) {
    return "Clipboard write is unavailable in this build.";
  }
  try {
    await navigator.clipboard.writeText(text);
    return "";
  } catch (error) {
    return error instanceof Error ? error.message : String(error);
  }
}

export function MetasploitPage({
  controller,
  projectId,
  projectName,
  profile,
  onProfileChange,
  onBack,
}: MetasploitPageProps) {
  const [category, setCategory] = useState<"exploits" | "auxiliary">("exploits");
  const [moduleQuery, setModuleQuery] = useState("");
  const [payload, setPayload] = useState("");
  const [format, setFormat] = useState("");
  const [lhost, setLhost] = useState("127.0.0.1");
  const [lport, setLport] = useState("4444");
  const [payloadError, setPayloadError] = useState("");
  const [moduleSource, setModuleSource] = useState("");
  const [moduleKind, setModuleKind] = useState("exploits");
  const [moduleError, setModuleError] = useState("");
  const [copyNotice, setCopyNotice] = useState("");
  const [exerciseId, setExerciseId] = useState("");
  const [labHost, setLabHost] = useState("127.0.0.1");
  const [labPort, setLabPort] = useState("");
  const [labError, setLabError] = useState("");
  const [activeSessionId, setActiveSessionId] = useState<string | null>(null);
  const transcriptRef = useRef<Uint8Array[]>([]);

  const payloads = controller.payloadOptions?.payloads ?? [];
  const formats = controller.payloadOptions?.formats ?? [];
  const selectedPayloadId = payload || payloads[0]?.id || "";
  const selectedFormatId = format || formats[0]?.id || "";
  const selectedPayload = payloads.find((item) => item.id === selectedPayloadId) ?? null;
  const selectedExercise = controller.exercises.find((item) => item.id === exerciseId) ?? controller.exercises[0] ?? null;
  const activeLabSession = controller.labSessions.find((item) => item.id === activeSessionId) ?? null;
  const filteredModules = controller.modules ? filterModules(controller.modules.modules, moduleQuery) : [];

  function buildPayloadRequest(): MsfvenomRequest | null {
    if (!selectedPayload || !selectedFormatId) {
      setPayloadError("Load the msfvenom options before planning a payload.");
      return null;
    }
    const lhostError = validateLhost(lhost, selectedPayload.needsHost);
    if (lhostError) {
      setPayloadError(lhostError);
      return null;
    }
    const lportError = validateLport(lport);
    if (lportError) {
      setPayloadError(lportError);
      return null;
    }
    setPayloadError("");
    return {
      payload: selectedPayload.id,
      format: selectedFormatId,
      lhost: selectedPayload.needsHost ? lhost.trim() : null,
      lport: Number(lport.trim()),
    };
  }

  function handlePlanPayload() {
    const request = buildPayloadRequest();
    if (!request) return;
    void controller.planPayload(request);
  }

  function handleRunPayload() {
    const request = buildPayloadRequest();
    if (!request) return;
    void controller.runPayload(request, projectId);
  }

  function handleInstallModule(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (!moduleSource.trim()) {
      setModuleError("Choose a module source folder, .rb file or .zip archive.");
      return;
    }
    setModuleError("");
    void controller.installModule(moduleSource.trim(), moduleKind);
  }

  function handleStartLab() {
    if (!selectedExercise) {
      setLabError("Choose an exercise.");
      return;
    }
    const portError = validateMsfLabTargetPort(labPort);
    if (portError) {
      setLabError(portError);
      return;
    }
    const host = labHost.trim();
    const hostError = validateMsfLabTargetHost(host || "127.0.0.1");
    if (hostError) {
      setLabError(hostError);
      return;
    }
    setLabError("");
    void controller.startLab(selectedExercise.id, projectId, host || null, labPort.trim() ? Number(labPort) : null).then((session) => {
      if (session) setActiveSessionId(session.id);
    });
  }

  function handleOpenLabConsole() {
    if (!activeLabSession) {
      setLabError("Start or select a lab session before opening its console.");
      return;
    }
    transcriptRef.current = [];
    setLabError("");
    void controller.openConsole("lab");
  }

  async function saveLabTranscriptNow(): Promise<void> {
    if (!activeLabSession) return;
    const text = decodeChunks(transcriptRef.current);
    if (!text) {
      setLabError("No console output has been captured for this session yet.");
      return;
    }
    setLabError("");
    transcriptRef.current = [];
    await controller.saveLabTranscript(activeLabSession.id, text);
  }

  function handleSaveTranscript() {
    void saveLabTranscriptNow();
  }

  async function handleCloseLabConsole() {
    await saveLabTranscriptNow();
    await controller.closeConsole();
  }

  function handleConsoleExit(code: number) {
    if (profile === "lab" && activeLabSession) {
      const sessionId = activeLabSession.id;
      const text = decodeChunks(transcriptRef.current);
      transcriptRef.current = [];
      if (text) {
        void controller.saveLabTranscript(sessionId, text).then(() => controller.closeConsole());
        return;
      }
    }
    if (code === 0) {
      void controller.closeConsole();
    }
  }

  async function handleCopy(text: string, label: string) {
    const error = await copyText(text);
    setCopyNotice(error ? `${label}: ${error}` : `${label} copied.`);
  }

  return (
    <div className="page tools-page msf-page">
      <PageHeader
        eyebrow="External framework"
        title="Metasploit"
        description="Metasploit is a standard external tool, not a custom RCE console. Raw msfconsole, curated presets, module browser, msfvenom, sessions and user modules. The app does not filter modules; the user chooses what to run."
        actions={
          <button type="button" className="btn" onClick={onBack}>
            <Icon name="arrow-right" size={14} className="arsenal-back-icon" />
            Back
          </button>
        }
      />

      <div className="msf-surface-note" role="note">
        <Icon name="shield" size={16} />
        <span>{MSF_SAFETY_NOTE}</span>
        <Badge tone="warn">Not gated by Safety Mode</Badge>
      </div>

      <div className="msf-profile-switch" role="group" aria-label="Metasploit profile">
        <button
          type="button"
          className={`segment${profile === "normal" ? " is-active" : ""}`}
          aria-pressed={profile === "normal"}
          onClick={() => onProfileChange("normal")}
        >
          Normal profile
        </button>
        <button
          type="button"
          className={`segment${profile === "lab" ? " is-active" : ""}`}
          aria-pressed={profile === "lab"}
          onClick={() => onProfileChange("lab")}
        >
          Lab profile
        </button>
        <span className="muted-note">Project: {projectName}</span>
      </div>

      {controller.error ? <ErrorBanner title="Metasploit" message={controller.error} /> : null}
      {controller.notice ? (
        <div className="notice" role="status">
          <Icon name="info" size={14} />
          <span>{controller.notice}</span>
        </div>
      ) : null}
      {copyNotice ? (
        <div className="notice" role="status">
          <Icon name="info" size={14} />
          <span>{copyNotice}</span>
        </div>
      ) : null}

      {profile === "normal" ? (
        <>
          <Section
            title="Raw msfconsole"
            description={MSF_RAW_CONSOLE_NOTE}
            actions={<Badge tone="warn" icon="terminal">Raw PTY</Badge>}
          >
            <div className="tool-actions">
              <button
                type="button"
                className="btn btn-primary"
                disabled={controller.consoleOpening}
                onClick={() => {
                  void controller.openConsole("normal");
                }}
              >
                <Icon name="terminal" size={14} />
                {controller.consoleOpening ? "Opening…" : "Open raw msfconsole"}
              </button>
              {controller.consoleSessionId ? (
                <button type="button" className="btn" onClick={() => void controller.closeConsole()}>
                  Close console
                </button>
              ) : null}
            </div>
            {controller.consoleSessionId ? (
              <div className="msf-console-frame" aria-label="Raw msfconsole terminal">
                <MsfConsoleView
                  sessionId={controller.consoleSessionId}
                  onError={() => controller.clearMessages()}
                  onExit={(code) => {
                    if (code === 0) void controller.closeConsole();
                  }}
                />
              </div>
            ) : (
              <p className="muted-note">
                The PTY starts the installed msfconsole with fixed argv. Crucible does not parse or filter the console prompt.
              </p>
            )}
          </Section>

          <Section
            title="Curated presets"
            description={MSF_PRESET_NOTE}
            actions={<Badge tone="neutral">{controller.presets.length} presets</Badge>}
          >
            {controller.presets.length === 0 ? (
              <EmptyState
                icon="terminal"
                title="No presets loaded"
                description="Open Metasploit from Toolbox to load the curated preset file."
              />
            ) : (
              <div className="tool-card-list">
                {controller.presets.map((preset) => (
                  <article className="tool-card" key={preset.id} aria-label={`${preset.name} preset`}>
                    <div className="tool-card-head">
                      <div>
                        <h3>{preset.name}</h3>
                        <p>{preset.description}</p>
                      </div>
                      <div className="tool-badge-row">
                        <Badge tone="neutral">{preset.category}</Badge>
                        <button
                          type="button"
                          className="btn btn-sm"
                          onClick={() => {
                            void handleCopy(presetText(preset), `${preset.name} preset`);
                          }}
                        >
                          Copy preset
                        </button>
                      </div>
                    </div>
                    <pre className="tool-command">{presetText(preset)}</pre>
                  </article>
                ))}
              </div>
            )}
          </Section>

          <Section
            title="Live module browser"
            description="Runs msfconsole with fixed argv to show exploits or auxiliary modules on demand. Listing a module never runs it."
            actions={<Badge tone="info">Live msfconsole</Badge>}
          >
            <div className="tool-inline-form">
              <label htmlFor="msf-module-category">Category</label>
              <select
                id="msf-module-category"
                className="input"
                value={category}
                onChange={(event) => setCategory(event.target.value as "exploits" | "auxiliary")}
              >
                <option value="exploits">Exploits</option>
                <option value="auxiliary">Auxiliary</option>
              </select>
              <button
                type="button"
                className="btn btn-primary"
                disabled={controller.modulesLoading}
                onClick={() => {
                  void controller.loadModules(category);
                }}
              >
                {controller.modulesLoading ? "Loading…" : "Load modules"}
              </button>
              <label htmlFor="msf-module-filter">Filter</label>
              <input
                id="msf-module-filter"
                className="input mono"
                value={moduleQuery}
                onChange={(event) => setModuleQuery(event.target.value)}
                placeholder="http, smb, 2017"
                autoComplete="off"
              />
            </div>
            {controller.modules ? (
              <>
                <p className="muted-note">
                  {filteredModules.length} of {controller.modules.modules.length} {controller.modules.category} modules.
                </p>
                <div className="table-wrap">
                  <table className="data-table" aria-label="Metasploit modules">
                    <thead>
                      <tr>
                        <th scope="col">Path</th>
                        <th scope="col">Rank</th>
                        <th scope="col">Disclosure</th>
                        <th scope="col">Description</th>
                      </tr>
                    </thead>
                    <tbody>
                      {filteredModules.map((module) => (
                        <tr key={module.path}>
                          <td className="mono cell-wrap">{module.path}</td>
                          <td>{moduleRankLabel(module.rank)}</td>
                          <td className="mono">{module.disclosure || "—"}</td>
                          <td className="cell-wrap">{module.name}</td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
                {filteredModules.length === 0 ? (
                  <p className="muted-note">No modules match this filter in the last live listing.</p>
                ) : null}
              </>
            ) : (
              <p className="muted-note">Load exploits or auxiliary modules from the installed msfconsole. No module is run by the browser.</p>
            )}
          </Section>

          <Section
            title="msfvenom payloads"
            description="Plan and generate a payload into the private payloads directory. Crucible hashes the file when the job exits."
            actions={<Badge tone="warn" icon="key">Explicit action</Badge>}
          >
            <div className="tool-form-grid">
              <div className="field field-wide">
                <label htmlFor="msf-payload">Payload</label>
                <select
                  id="msf-payload"
                  className="input"
                  value={selectedPayloadId}
                  onChange={(event) => setPayload(event.target.value)}
                >
                  {payloads.map((item) => (
                    <option key={item.id} value={item.id}>
                      {item.label} ({item.id})
                    </option>
                  ))}
                </select>
              </div>
              <div className="field">
                <label htmlFor="msf-format">Format</label>
                <select
                  id="msf-format"
                  className="input"
                  value={selectedFormatId}
                  onChange={(event) => setFormat(event.target.value)}
                >
                  {formats.map((item) => (
                    <option key={item.id} value={item.id}>
                      {item.id} (.{item.extension})
                    </option>
                  ))}
                </select>
              </div>
              <div className="field">
                <label htmlFor="msf-lhost">LHOST</label>
                <input
                  id="msf-lhost"
                  className="input mono"
                  value={lhost}
                  onChange={(event) => setLhost(event.target.value)}
                  disabled={selectedPayload ? !selectedPayload.needsHost : false}
                  autoComplete="off"
                  spellCheck={false}
                />
              </div>
              <div className="field">
                <label htmlFor="msf-lport">LPORT</label>
                <input
                  id="msf-lport"
                  className="input mono"
                  value={lport}
                  onChange={(event) => setLport(event.target.value)}
                  inputMode="numeric"
                  autoComplete="off"
                />
              </div>
              <div className="field field-wide">
                <div className="tool-actions">
                  <button type="button" className="btn" onClick={handlePlanPayload}>
                    Preview payload
                  </button>
                  <button
                    type="button"
                    className="btn btn-primary"
                    disabled={controller.payloadRunning}
                    onClick={handleRunPayload}
                  >
                    {controller.payloadRunning ? "Generating…" : "Generate payload"}
                  </button>
                  {controller.payloadRunning ? <span className="muted-note">Waiting for the msfvenom job to exit.</span> : null}
                </div>
                {payloadError ? <p className="form-error">{payloadError}</p> : null}
              </div>
            </div>
            {controller.payloadPlan ? (
              <div className="tool-plan tool-result">
                <div className="tool-plan-head">
                  <Badge tone="info">Preview only</Badge>
                  <span className="mono">{controller.payloadPlan.outputPath}</span>
                </div>
                <pre className="tool-command">{formatMsfvenomCommand(controller.payloadPlan)}</pre>
                {controller.payloadPlan.lhost ? (
                  <p className="muted-note">
                    LHOST {controller.payloadPlan.lhost} · LPORT {controller.payloadPlan.lport}
                  </p>
                ) : (
                  <p className="muted-note">LPORT {controller.payloadPlan.lport}</p>
                )}
              </div>
            ) : null}
            {controller.payloads.length > 0 ? (
              <div className="table-wrap tool-result">
                <table className="data-table" aria-label="msfvenom payload history">
                  <thead>
                    <tr>
                      <th scope="col">Payload</th>
                      <th scope="col">Status</th>
                      <th scope="col">SHA-256</th>
                      <th scope="col">Bytes</th>
                      <th scope="col">File</th>
                      <th scope="col">Action</th>
                    </tr>
                  </thead>
                  <tbody>
                    {controller.payloads.map((record) => (
                      <tr key={record.id}>
                        <td className="cell-wrap">{payloadOptionLabel(record)}</td>
                        <td>
                          <Badge tone={record.status === "verified" ? "safe" : record.status === "failed" ? "danger" : "warn"}>
                            {payloadStatusLabel(record.status)}
                          </Badge>
                        </td>
                        <td className="mono">{shortHash(record.sha256)}</td>
                        <td className="mono">{record.sizeBytes ?? "—"}</td>
                        <td className="mono cell-wrap">{record.path}</td>
                        <td>
                          {record.status !== "verified" ? (
                            <button
                              type="button"
                              className="btn btn-sm"
                              disabled={controller.payloadVerifying}
                              onClick={() => {
                                void controller.verifyPayload(record.id);
                              }}
                            >
                              Verify
                            </button>
                          ) : (
                            <span className="muted-note">Hashed</span>
                          )}
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            ) : null}
          </Section>

          <Section
            title="Sessions"
            description="Runs msfconsole with fixed argv to list sessions. Interact with a session only through the raw console; Crucible has no remote shell of its own."
            actions={<Badge tone="info">{controller.sessions.length} listed</Badge>}
          >
            <div className="tool-actions">
              <button
                type="button"
                className="btn btn-primary"
                disabled={controller.sessionsLoading}
                onClick={() => {
                  void controller.loadSessions();
                }}
              >
                {controller.sessionsLoading ? "Listing…" : "List sessions"}
              </button>
            </div>
            {controller.sessions.length > 0 ? (
              <div className="table-wrap tool-result">
                <table className="data-table" aria-label="Metasploit sessions">
                  <thead>
                    <tr>
                      <th scope="col">ID</th>
                      <th scope="col">Name</th>
                      <th scope="col">Type</th>
                      <th scope="col">Information</th>
                      <th scope="col">Connection</th>
                      <th scope="col">Console command</th>
                    </tr>
                  </thead>
                  <tbody>
                    {controller.sessions.map((session) => (
                      <tr key={session.id}>
                        <td className="mono">{session.id}</td>
                        <td>{session.name || "—"}</td>
                        <td className="mono">{session.kind}</td>
                        <td className="cell-wrap">{session.information}</td>
                        <td className="mono cell-wrap">{session.connection}</td>
                        <td>
                          <button
                            type="button"
                            className="btn btn-sm"
                            onClick={() => {
                              void handleCopy(sessionInteractCommand(session.id), "Session command");
                            }}
                          >
                            Copy interact
                          </button>
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            ) : (
              <p className="muted-note tool-result">No sessions listed yet. Sessions are shown only after an explicit msfconsole call.</p>
            )}
          </Section>

          <Section
            title="User modules"
            description="Explicit installation of a chosen folder, .rb file or .zip archive into the private Metasploit modules directory. Nothing is executed on open or install."
            actions={<Badge tone="warn" icon="folder-plus">Explicit install</Badge>}
          >
            <p className="tool-warning" role="note">
              {MSF_MODULE_WARNING}
            </p>
            <form className="tool-inline-form tool-result" onSubmit={handleInstallModule} noValidate>
              <label htmlFor="msf-module-source">Source folder, .rb file or .zip archive</label>
              <input
                id="msf-module-source"
                className="input mono"
                value={moduleSource}
                onChange={(event) => {
                  setModuleSource(event.target.value);
                  if (moduleError) setModuleError("");
                }}
                placeholder="/home/you/modules, /home/you/module.rb or /home/you/modules.zip"
                autoComplete="off"
                spellCheck={false}
              />
              <label htmlFor="msf-module-kind">Kind</label>
              <select
                id="msf-module-kind"
                className="input"
                value={moduleKind}
                onChange={(event) => setModuleKind(event.target.value)}
              >
                <option value="exploits">exploits</option>
                <option value="auxiliary">auxiliary</option>
                <option value="payloads">payloads</option>
                <option value="post">post</option>
                <option value="nops">nops</option>
                <option value="encoders">encoders</option>
              </select>
              <button type="submit" className="btn btn-primary" disabled={controller.installing}>
                {controller.installing ? "Installing…" : "Install module"}
              </button>
            </form>
            {moduleError ? <p className="form-error">{moduleError}</p> : null}
            {controller.installWarning ? (
              <p className="muted-note tool-result" role="status">
                {controller.installWarning}
              </p>
            ) : null}
            {controller.installedModules.length > 0 ? (
              <div className="table-wrap tool-result">
                <table className="data-table" aria-label="Installed Metasploit modules">
                  <thead>
                    <tr>
                      <th scope="col">Module</th>
                      <th scope="col">Installed path</th>
                      <th scope="col">SHA-256</th>
                      <th scope="col">Action</th>
                    </tr>
                  </thead>
                  <tbody>
                    {controller.installedModules.map((module) => (
                      <tr key={module.id}>
                        <td>{installedModuleLabel(module)}</td>
                        <td className="mono cell-wrap">{module.path}</td>
                        <td className="mono">{shortHash(module.sha256)}</td>
                        <td>
                          <button
                            type="button"
                            className="btn btn-sm"
                            onClick={() => {
                              void controller.removeModule(module.id);
                            }}
                          >
                            Remove
                          </button>
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            ) : null}
          </Section>
        </>
      ) : (
        <>
          <Section
            title="Guided exercises"
            description={MSF_LAB_NOTE}
            actions={<Badge tone="lab" icon="flask">Lab profile</Badge>}
          >
            {controller.exercises.length === 0 ? (
              <EmptyState
                icon="flask"
                title="No lab exercises loaded"
                description="Open Metasploit from Toolbox to load the embedded guided exercises."
              />
            ) : (
              <div className="msf-lab-grid">
                <div className="msf-exercise-list" role="list" aria-label="Metasploit lab exercises">
                  {controller.exercises.map((exercise) => (
                    <button
                      key={exercise.id}
                      type="button"
                      role="listitem"
                      className={`msf-exercise-card${selectedExercise?.id === exercise.id ? " is-active" : ""}`}
                      aria-pressed={selectedExercise?.id === exercise.id}
                      onClick={() => setExerciseId(exercise.id)}
                    >
                      <span className="msf-exercise-title">{exercise.title}</span>
                      <span className="muted-note">{exercise.difficulty} · {exercise.targetLabel}</span>
                    </button>
                  ))}
                </div>
                {selectedExercise ? (
                  <article className="msf-exercise-detail" aria-label="Selected exercise walkthrough">
                    <header>
                      <h3>{selectedExercise.title}</h3>
                      <Badge tone="lab">{selectedExercise.difficulty}</Badge>
                    </header>
                    <p>{selectedExercise.objective}</p>
                    <ol className="msf-step-list">
                      {selectedExercise.steps.map((step) => (
                        <li key={step.title}>
                          <strong>{step.title}</strong>
                          <p>{step.instruction}</p>
                          <pre className="tool-command">{step.commands.join("\n")}</pre>
                          <p className="muted-note">Expected: {step.expected}</p>
                        </li>
                      ))}
                    </ol>
                    <p className="muted-note">{selectedExercise.resetNote}</p>
                  </article>
                ) : null}
              </div>
            )}
            <div className="tool-form-grid tool-result">
              <div className="field">
                <label htmlFor="msf-lab-host">Lab target host</label>
                <input
                  id="msf-lab-host"
                  className="input mono"
                  value={labHost}
                  onChange={(event) => {
                    setLabHost(event.target.value);
                    if (labError) setLabError("");
                  }}
                  autoComplete="off"
                  spellCheck={false}
                />
              </div>
              <div className="field">
                <label htmlFor="msf-lab-port">Lab target port (optional)</label>
                <input
                  id="msf-lab-port"
                  className="input mono"
                  value={labPort}
                  onChange={(event) => {
                    setLabPort(event.target.value);
                    if (labError) setLabError("");
                  }}
                  inputMode="numeric"
                  placeholder="managed target port"
                  autoComplete="off"
                />
              </div>
              <div className="field field-wide">
                <div className="tool-actions">
                  <button
                    type="button"
                    className="btn btn-primary"
                    disabled={controller.labBusy || !selectedExercise}
                    onClick={handleStartLab}
                  >
                    <Icon name="flask" size={14} />
                    {controller.labBusy ? "Starting…" : "Start exercise"}
                  </button>
                  <span className="muted-note">
                    The lab guard accepts only the managed 127.0.0.1 target; public IPs and host interfaces are refused.
                  </span>
                </div>
                {labError ? <p className="form-error">{labError}</p> : null}
              </div>
            </div>
          </Section>

          <Section
            title="Disposable target and console"
            description="Reset clears target state only. The session transcript and walkthrough code stay in the session store; replay creates a new run id."
            actions={
              activeLabSession ? (
                <Badge tone={activeLabSession.status === "active" ? "safe" : "neutral"}>{activeLabSession.status}</Badge>
              ) : null
            }
          >
            {activeLabSession ? (
              <>
                <dl className="tool-kv">
                  <dt>Target</dt>
                  <dd className="mono">{activeLabSession.targetHost}:{activeLabSession.targetPort}</dd>
                  <dt>Exercise</dt>
                  <dd>{activeLabSession.exerciseId}</dd>
                  <dt>Run ID</dt>
                  <dd className="mono">{activeLabSession.runId}</dd>
                  <dt>Transcript</dt>
                  <dd>{activeLabSession.transcript ? `${activeLabSession.transcript.length} chars stored` : "empty"}</dd>
                </dl>
                <div className="tool-actions tool-result">
                  <button
                    type="button"
                    className="btn btn-primary"
                    disabled={controller.consoleOpening}
                    onClick={handleOpenLabConsole}
                  >
                    <Icon name="terminal" size={14} />
                    {controller.consoleOpening ? "Opening…" : "Open lab console"}
                  </button>
                  <button
                    type="button"
                    className="btn"
                    disabled={controller.labBusy}
                    onClick={handleSaveTranscript}
                  >
                    Save transcript
                  </button>
                  {controller.consoleSessionId && controller.consoleProfile === "lab" ? (
                    <button
                      type="button"
                      className="btn"
                      disabled={controller.labBusy}
                      onClick={() => {
                        void handleCloseLabConsole();
                      }}
                    >
                      Close lab console
                    </button>
                  ) : null}
                  <button
                    type="button"
                    className="btn"
                    disabled={controller.labBusy}
                    onClick={() => {
                      void controller.resetLab(activeLabSession.id);
                    }}
                  >
                    Reset target
                  </button>
                  <button
                    type="button"
                    className="btn"
                    disabled={controller.labBusy}
                    onClick={() => {
                      void controller.replayLab(activeLabSession.id).then((session) => {
                        if (session) setActiveSessionId(session.id);
                      });
                    }}
                  >
                    Replay
                  </button>
                </div>
                {controller.consoleSessionId && controller.consoleProfile === "lab" ? (
                  <div className="msf-console-frame tool-result" aria-label="Metasploit lab console terminal">
                    <MsfConsoleView
                      sessionId={controller.consoleSessionId}
                      onData={(chunk) => {
                        transcriptRef.current.push(chunk);
                      }}
                      onExit={handleConsoleExit}
                      onError={() => controller.clearMessages()}
                    />
                  </div>
                ) : null}
                {activeLabSession.transcript ? (
                  <pre className="tool-preview tool-result" aria-label="Saved lab transcript">
                    {activeLabSession.transcript}
                  </pre>
                ) : null}
              </>
            ) : (
              <p className="muted-note">Start an exercise or select a stored session below to open the disposable target console.</p>
            )}
          </Section>

          <Section
            title="Lab session store"
            description="Older sessions keep their transcript and walkthrough code snapshot. Replay starts a fresh run id and never deletes the earlier record."
            actions={<Badge tone="neutral">{controller.labSessions.length} sessions</Badge>}
          >
            {controller.labSessions.length === 0 ? (
              <p className="muted-note">No lab sessions yet in project {projectName}.</p>
            ) : (
              <div className="table-wrap">
                <table className="data-table" aria-label="Metasploit lab sessions">
                  <thead>
                    <tr>
                      <th scope="col">Run ID</th>
                      <th scope="col">Exercise</th>
                      <th scope="col">Target</th>
                      <th scope="col">Status</th>
                      <th scope="col">Transcript</th>
                      <th scope="col">Code</th>
                      <th scope="col">Action</th>
                    </tr>
                  </thead>
                  <tbody>
                    {controller.labSessions.map((session) => (
                      <tr key={session.id}>
                        <td className="mono">{session.runId}</td>
                        <td>{session.exerciseId}</td>
                        <td className="mono">{session.targetHost}:{session.targetPort}</td>
                        <td>{session.status}</td>
                        <td className="mono">{session.transcript.length} chars</td>
                        <td className="mono">{session.code.length} steps</td>
                        <td>
                          <button
                            type="button"
                            className="btn btn-sm"
                            onClick={() => setActiveSessionId(session.id)}
                          >
                            Select
                          </button>
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            )}
          </Section>
        </>
      )}
    </div>
  );
}
