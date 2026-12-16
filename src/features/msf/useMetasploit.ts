import { useRef, useState } from "react";
import { msfConsoleOpen, terminalClose } from "../../platform/terminal";
import {
  listJobs,
  msfLabExercises,
  msfLabReplay,
  msfLabReset,
  msfLabSaveTranscript,
  msfLabSessions,
  msfLabStart,
  msfModuleInstall,
  msfModuleList,
  msfModuleRemove,
  msfModules,
  msfPresets,
  msfSessions,
  msfvenomOptions,
  msfvenomPayloads,
  msfvenomPlan,
  msfvenomRun,
  msfvenomVerify,
  type MsfLabExercise,
  type MsfLabSession,
  type MsfModuleInstallResult,
  type MsfModuleRecord,
  type MsfModulesView,
  type MsfPayloadRecord,
  type MsfPreset,
  type MsfSession,
  type MsfvenomOptions,
  type MsfvenomPlan,
  type MsfvenomRequest,
} from "../../platform/api";

function describeError(error: unknown): string {
  return error instanceof Error ? error.message : String(error);
}

export type MsfProfile = "normal" | "lab";

export type MetasploitController = {
  presets: MsfPreset[];
  modules: MsfModulesView | null;
  modulesLoading: boolean;
  sessions: MsfSession[];
  sessionsLoading: boolean;
  payloadOptions: MsfvenomOptions | null;
  payloadPlan: MsfvenomPlan | null;
  payloads: MsfPayloadRecord[];
  payloadRunning: boolean;
  payloadVerifying: boolean;
  installWarning: string;
  installedModules: MsfModuleRecord[];
  installing: boolean;
  exercises: MsfLabExercise[];
  labSessions: MsfLabSession[];
  labBusy: boolean;
  loading: boolean;
  error: string;
  notice: string;
  consoleSessionId: string | null;
  consoleProfile: MsfProfile | null;
  consoleOpening: boolean;
  open: (projectId?: string) => Promise<void>;
  loadModules: (category: "exploits" | "auxiliary") => Promise<void>;
  loadSessions: () => Promise<void>;
  planPayload: (request: MsfvenomRequest) => Promise<MsfvenomPlan | null>;
  runPayload: (request: MsfvenomRequest, projectId?: string) => Promise<void>;
  verifyPayload: (payloadId: string) => Promise<void>;
  handleJobExit: (jobId: string, exitCode: number | null) => void;
  installModule: (sourcePath: string, kind: string) => Promise<MsfModuleInstallResult | null>;
  removeModule: (id: string) => Promise<void>;
  loadLabSessions: (projectId?: string) => Promise<void>;
  startLab: (
    exerciseId: string,
    projectId?: string,
    targetHost?: string | null,
    targetPort?: number | null,
  ) => Promise<MsfLabSession | null>;
  saveLabTranscript: (sessionId: string, transcript: string) => Promise<void>;
  resetLab: (sessionId: string) => Promise<void>;
  replayLab: (sessionId: string) => Promise<MsfLabSession | null>;
  openConsole: (profile: MsfProfile) => Promise<void>;
  closeConsole: () => Promise<void>;
  clearMessages: () => void;
};

export function useMetasploit(onJobsChanged?: () => void): MetasploitController {
  const [presets, setPresets] = useState<MsfPreset[]>([]);
  const [modules, setModules] = useState<MsfModulesView | null>(null);
  const [modulesLoading, setModulesLoading] = useState(false);
  const [sessions, setSessions] = useState<MsfSession[]>([]);
  const [sessionsLoading, setSessionsLoading] = useState(false);
  const [payloadOptions, setPayloadOptions] = useState<MsfvenomOptions | null>(null);
  const [payloadPlan, setPayloadPlan] = useState<MsfvenomPlan | null>(null);
  const [payloads, setPayloads] = useState<MsfPayloadRecord[]>([]);
  const [payloadRunning, setPayloadRunning] = useState(false);
  const [payloadVerifying, setPayloadVerifying] = useState(false);
  const [installWarning, setInstallWarning] = useState("");
  const [installedModules, setInstalledModules] = useState<MsfModuleRecord[]>([]);
  const [installing, setInstalling] = useState(false);
  const [exercises, setExercises] = useState<MsfLabExercise[]>([]);
  const [labSessions, setLabSessions] = useState<MsfLabSession[]>([]);
  const [labBusy, setLabBusy] = useState(false);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState("");
  const [notice, setNotice] = useState("");
  const [consoleSessionId, setConsoleSessionId] = useState<string | null>(null);
  const [consoleProfile, setConsoleProfile] = useState<MsfProfile | null>(null);
  const [consoleOpening, setConsoleOpening] = useState(false);
  const activePayloadRef = useRef<{ jobId: string; payloadId: string } | null>(null);
  const jobsChanged = useRef(onJobsChanged);
  jobsChanged.current = onJobsChanged;

  async function open(projectId?: string) {
    setLoading(true);
    setError("");
    setNotice("");
    const results = await Promise.allSettled([
      msfPresets(),
      msfvenomOptions(),
      msfModuleList(),
      msfvenomPayloads(projectId, 50),
      msfLabExercises(),
      msfLabSessions(projectId, 50),
    ]);
    const [presetsResult, optionsResult, modulesResult, payloadsResult, exercisesResult, labResult] = results;
    if (presetsResult.status === "fulfilled") setPresets(presetsResult.value);
    if (optionsResult.status === "fulfilled") setPayloadOptions(optionsResult.value);
    if (modulesResult.status === "fulfilled") setInstalledModules(modulesResult.value);
    if (payloadsResult.status === "fulfilled") setPayloads(payloadsResult.value);
    if (exercisesResult.status === "fulfilled") setExercises(exercisesResult.value);
    if (labResult.status === "fulfilled") setLabSessions(labResult.value);
    const failure = results.find((result) => result.status === "rejected");
    if (failure && failure.status === "rejected") {
      setError(`Metasploit setup failed. ${describeError(failure.reason)}`);
    }
    setLoading(false);
  }

  async function loadModules(category: "exploits" | "auxiliary") {
    setModulesLoading(true);
    setError("");
    setNotice("");
    try {
      const view = await msfModules(category);
      setModules(view);
      setNotice(`Loaded ${view.modules.length} ${category} module${view.modules.length === 1 ? "" : "s"} from msfconsole.`);
    } catch (caught) {
      setModules(null);
      setError(`Metasploit module browser failed. ${describeError(caught)}`);
    } finally {
      setModulesLoading(false);
    }
  }

  async function loadSessions() {
    setSessionsLoading(true);
    setError("");
    setNotice("");
    try {
      const list = await msfSessions();
      setSessions(list);
      setNotice(`msfconsole reported ${list.length} session${list.length === 1 ? "" : "s"}.`);
    } catch (caught) {
      setSessions([]);
      setError(`Metasploit session list failed. ${describeError(caught)}`);
    } finally {
      setSessionsLoading(false);
    }
  }

  async function planPayload(request: MsfvenomRequest) {
    setError("");
    setNotice("");
    try {
      const plan = await msfvenomPlan(request);
      setPayloadPlan(plan);
      return plan;
    } catch (caught) {
      setPayloadPlan(null);
      setError(`msfvenom plan failed. ${describeError(caught)}`);
      return null;
    }
  }

  async function verifyPayload(payloadId: string) {
    setPayloadVerifying(true);
    try {
      const record = await msfvenomVerify(payloadId);
      setPayloads((current) => [record, ...current.filter((item) => item.id !== record.id)]);
      if (record.status === "verified") {
        setNotice(`Payload verified: ${record.sha256 ?? "hash unavailable"}.`);
      } else {
        setNotice(`Payload verification finished with status ${record.status}.`);
      }
    } catch (caught) {
      setError(`msfvenom verification failed. ${describeError(caught)}`);
    } finally {
      setPayloadVerifying(false);
      setPayloadRunning(false);
      activePayloadRef.current = null;
      jobsChanged.current?.();
    }
  }

  function handleJobExit(jobId: string) {
    const active = activePayloadRef.current;
    if (active && active.jobId === jobId) {
      void verifyPayload(active.payloadId);
    }
  }

  async function runPayload(request: MsfvenomRequest, projectId?: string) {
    setError("");
    setNotice("");
    setPayloadPlan(null);
    try {
      const plan = await msfvenomPlan(request);
      setPayloadPlan(plan);
      const record = await msfvenomRun(request, projectId);
      setPayloads((current) => [record, ...current.filter((item) => item.id !== record.id)]);
      if (record.status === "running") {
        activePayloadRef.current = { jobId: record.jobId, payloadId: record.id };
        setPayloadRunning(true);
        setNotice(`msfvenom started job ${record.jobId}; the payload will be hashed when it exits.`);
        jobsChanged.current?.();
        const jobs = await listJobs(projectId, 50);
        const job = jobs.find((candidate) => candidate.id === record.jobId);
        if (job && job.status !== "running" && activePayloadRef.current?.jobId === record.jobId) {
          void verifyPayload(record.id);
        }
      } else {
        setNotice(`msfvenom payload ${record.status}: ${record.sha256 ?? "no hash"}.`);
        jobsChanged.current?.();
      }
    } catch (caught) {
      setError(`msfvenom did not start. ${describeError(caught)}`);
      setPayloadRunning(false);
    }
  }

  async function installModule(sourcePath: string, kind: string) {
    setInstalling(true);
    setError("");
    setNotice("");
    try {
      const result = await msfModuleInstall(sourcePath.trim(), kind);
      setInstalledModules((current) => [...result.modules, ...current]);
      setInstallWarning(result.warning);
      setNotice(`Installed ${result.modules.length} module file${result.modules.length === 1 ? "" : "s"}. Nothing was run.`);
      return result;
    } catch (caught) {
      setError(`Module install failed. ${describeError(caught)}`);
      return null;
    } finally {
      setInstalling(false);
    }
  }

  async function removeModule(id: string) {
    setError("");
    setNotice("");
    try {
      await msfModuleRemove(id);
      setInstalledModules((current) => current.filter((module) => module.id !== id));
      setNotice("Installed module removed.");
    } catch (caught) {
      setError(`Module removal failed. ${describeError(caught)}`);
    }
  }

  async function loadLabSessions(projectId?: string) {
    try {
      setLabSessions(await msfLabSessions(projectId, 50));
    } catch (caught) {
      setError(`Metasploit lab sessions failed. ${describeError(caught)}`);
    }
  }

  async function startLab(
    exerciseId: string,
    projectId?: string,
    targetHost?: string | null,
    targetPort?: number | null,
  ) {
    setLabBusy(true);
    setError("");
    setNotice("");
    try {
      const session = await msfLabStart(exerciseId, projectId, targetHost ?? null, targetPort ?? null);
      setLabSessions((current) => [session, ...current]);
      setNotice(`Lab exercise started against ${session.targetHost}:${session.targetPort}.`);
      return session;
    } catch (caught) {
      setError(`Lab exercise did not start. ${describeError(caught)}`);
      return null;
    } finally {
      setLabBusy(false);
    }
  }

  async function saveLabTranscript(sessionId: string, transcript: string) {
    if (!transcript) return;
    try {
      const session = await msfLabSaveTranscript(sessionId, transcript);
      setLabSessions((current) => [session, ...current.filter((item) => item.id !== session.id)]);
      setNotice("Lab console transcript saved to the session record.");
    } catch (caught) {
      setError(`Transcript save failed. ${describeError(caught)}`);
    }
  }

  async function resetLab(sessionId: string) {
    setLabBusy(true);
    setError("");
    setNotice("");
    try {
      const session = await msfLabReset(sessionId);
      setLabSessions((current) => [session, ...current.filter((item) => item.id !== session.id)]);
      setNotice("Disposable target state reset; the transcript and walkthrough code were kept.");
    } catch (caught) {
      setError(`Lab reset failed. ${describeError(caught)}`);
    } finally {
      setLabBusy(false);
    }
  }

  async function replayLab(sessionId: string) {
    setLabBusy(true);
    setError("");
    setNotice("");
    try {
      const session = await msfLabReplay(sessionId);
      setLabSessions((current) => [
        session,
        ...current.map((item) => (item.id === sessionId ? { ...item, status: "replayed" } : item)),
      ]);
      setNotice(`Replay started with run ${session.runId}; the earlier session record is kept.`);
      return session;
    } catch (caught) {
      setError(`Lab replay failed. ${describeError(caught)}`);
      return null;
    } finally {
      setLabBusy(false);
    }
  }

  async function openConsole(profile: MsfProfile) {
    if (consoleOpening) return;
    setConsoleOpening(true);
    setError("");
    setNotice("");
    try {
      const sessionId = await msfConsoleOpen(profile, 100, 30);
      setConsoleSessionId(sessionId);
      setConsoleProfile(profile);
      setNotice(`Raw msfconsole opened (${profile} profile).`);
    } catch (caught) {
      setError(`msfconsole did not open. ${describeError(caught)}`);
    } finally {
      setConsoleOpening(false);
    }
  }

  async function closeConsole() {
    const sessionId = consoleSessionId;
    setConsoleSessionId(null);
    setConsoleProfile(null);
    if (!sessionId) return;
    try {
      await terminalClose(sessionId);
    } catch {
      return;
    }
  }

  function clearMessages() {
    setError("");
    setNotice("");
  }

  return {
    presets,
    modules,
    modulesLoading,
    sessions,
    sessionsLoading,
    payloadOptions,
    payloadPlan,
    payloads,
    payloadRunning,
    payloadVerifying,
    installWarning,
    installedModules,
    installing,
    exercises,
    labSessions,
    labBusy,
    loading,
    error,
    notice,
    consoleSessionId,
    consoleProfile,
    consoleOpening,
    open,
    loadModules,
    loadSessions,
    planPayload,
    runPayload,
    verifyPayload,
    handleJobExit,
    installModule,
    removeModule,
    loadLabSessions,
    startLab,
    saveLabTranscript,
    resetLab,
    replayLab,
    openConsole,
    closeConsole,
    clearMessages,
  };
}
