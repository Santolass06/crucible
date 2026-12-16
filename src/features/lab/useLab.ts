import { useRef, useState } from "react";
import { labShellOpen, terminalClose } from "../../platform/terminal";
import {
  labCatalog,
  labCleanup,
  labDetail,
  labImagePull,
  labMarkProgress,
  labProbeIsolation,
  labReplay,
  labReset,
  labRestart,
  labRunExploit,
  labSaveTranscript,
  labSessions,
  labStart,
  labStop,
  type LabCatalogView,
  type LabDetailView,
  type LabIsolationReport,
  type LabSessionView,
} from "../../platform/api";

function describeError(error: unknown): string {
  return error instanceof Error ? error.message : String(error);
}

export type LabController = {
  catalog: LabCatalogView | null;
  detail: LabDetailView | null;
  detailLoading: boolean;
  selectedLabId: string | null;
  sessions: LabSessionView[];
  activeSessionId: string | null;
  isolation: LabIsolationReport | null;
  shellSessionId: string | null;
  shellOpening: boolean;
  busy: boolean;
  loading: boolean;
  error: string;
  notice: string;
  open: (projectId?: string) => Promise<void>;
  refresh: (projectId?: string) => Promise<void>;
  selectLab: (labId: string) => Promise<void>;
  selectSession: (sessionId: string) => Promise<void>;
  pullImage: (labId: string, variant: string, digest: string, confirmed: boolean) => Promise<void>;
  startLab: (labId: string, variant: string, projectId?: string, cpus?: number | null, memoryMb?: number | null) => Promise<LabSessionView | null>;
  stopLab: (sessionId: string) => Promise<void>;
  restartLab: (sessionId: string) => Promise<void>;
  resetLab: (sessionId: string) => Promise<void>;
  replayLab: (sessionId: string) => Promise<void>;
  runExploit: (sessionId: string) => Promise<void>;
  probeIsolation: (sessionId: string) => Promise<void>;
  cleanupOrphans: () => Promise<void>;
  saveTranscript: (sessionId: string, transcript: string) => Promise<void>;
  markProgress: (sessionId: string, step: string) => Promise<void>;
  openShell: (sessionId: string) => Promise<void>;
  closeShell: () => Promise<void>;
  clearMessages: () => void;
};

function replaceSession(sessions: LabSessionView[], next: LabSessionView): LabSessionView[] {
  const exists = sessions.some((session) => session.id === next.id);
  if (exists) return sessions.map((session) => (session.id === next.id ? next : session));
  return [next, ...sessions];
}

export function useLab(): LabController {
  const [catalog, setCatalog] = useState<LabCatalogView | null>(null);
  const [detail, setDetail] = useState<LabDetailView | null>(null);
  const [detailLoading, setDetailLoading] = useState(false);
  const [selectedLabId, setSelectedLabId] = useState<string | null>(null);
  const [sessions, setSessions] = useState<LabSessionView[]>([]);
  const [activeSessionId, setActiveSessionId] = useState<string | null>(null);
  const [isolation, setIsolation] = useState<LabIsolationReport | null>(null);
  const [shellSessionId, setShellSessionId] = useState<string | null>(null);
  const [shellOpening, setShellOpening] = useState(false);
  const [busy, setBusy] = useState(false);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState("");
  const [notice, setNotice] = useState("");
  const selectedRef = useRef<string | null>(null);
  selectedRef.current = selectedLabId;

  async function open(projectId?: string) {
    setLoading(true);
    setError("");
    const results = await Promise.allSettled([labCatalog(), labSessions(projectId, 100)]);
    const [catalogResult, sessionsResult] = results;
    if (catalogResult.status === "fulfilled") setCatalog(catalogResult.value);
    if (sessionsResult.status === "fulfilled") setSessions(sessionsResult.value);
    const failure = results.find((result) => result.status === "rejected");
    if (failure && failure.status === "rejected") {
      setError(`Lab setup failed. ${describeError(failure.reason)}`);
    }
    setLoading(false);
  }

  async function refresh(projectId?: string) {
    try {
      const [catalogResult, sessionsResult] = await Promise.all([labCatalog(), labSessions(projectId, 100)]);
      setCatalog(catalogResult);
      setSessions(sessionsResult);
      const selected = selectedRef.current;
      if (selected) {
        try {
          setDetail(await labDetail(selected));
        } catch (caught) {
          setError(`Lab detail failed. ${describeError(caught)}`);
        }
      }
    } catch (caught) {
      setError(`Lab refresh failed. ${describeError(caught)}`);
    }
  }

  async function selectLab(labId: string) {
    setSelectedLabId(labId);
    selectedRef.current = labId;
    setDetailLoading(true);
    setError("");
    setNotice("");
    setIsolation(null);
    try {
      const view = await labDetail(labId);
      setDetail(view);
    } catch (caught) {
      setDetail(null);
      setError(`Lab detail failed. ${describeError(caught)}`);
    } finally {
      setDetailLoading(false);
    }
  }

  async function selectSession(sessionId: string) {
    const session = sessions.find((item) => item.id === sessionId);
    if (!session) return;
    setActiveSessionId(sessionId);
    setIsolation(null);
    if (session.labId !== selectedRef.current) {
      await selectLab(session.labId);
    }
  }

  async function pullImage(labId: string, variant: string, digest: string, confirmed: boolean) {
    setBusy(true);
    setError("");
    setNotice("");
    try {
      const plan = await labImagePull(labId, variant, digest, confirmed);
      setNotice(`${variant} image approved: ${plan.note}`);
      if (selectedRef.current === labId) setDetail(await labDetail(labId));
    } catch (caught) {
      setError(`Image pull failed. ${describeError(caught)}`);
    } finally {
      setBusy(false);
    }
  }

  async function startLab(
    labId: string,
    variant: string,
    projectId?: string,
    cpus?: number | null,
    memoryMb?: number | null,
  ) {
    setBusy(true);
    setError("");
    setNotice("");
    try {
      const session = await labStart(labId, projectId, variant, cpus, memoryMb);
      setSessions((current) => replaceSession(current, session));
      setActiveSessionId(session.id);
      setIsolation(null);
      if (selectedRef.current === labId) setDetail(await labDetail(labId));
      setNotice(`${variant} target started on 127.0.0.1:${session.targetPort}.`);
      return session;
    } catch (caught) {
      setError(`Lab did not start. ${describeError(caught)}`);
      return null;
    } finally {
      setBusy(false);
    }
  }

  async function stopLab(sessionId: string) {
    setBusy(true);
    setError("");
    setNotice("");
    try {
      const session = await labStop(sessionId);
      setSessions((current) => replaceSession(current, session));
      setNotice("Lab target stopped; container state is preserved for restart or reset.");
    } catch (caught) {
      setError(`Lab stop failed. ${describeError(caught)}`);
    } finally {
      setBusy(false);
    }
  }

  async function restartLab(sessionId: string) {
    setBusy(true);
    setError("");
    setNotice("");
    try {
      const session = await labRestart(sessionId);
      setSessions((current) => replaceSession(current, session));
      setNotice("Lab target restarted with its preserved state.");
    } catch (caught) {
      setError(`Lab restart failed. ${describeError(caught)}`);
    } finally {
      setBusy(false);
    }
  }

  async function resetLab(sessionId: string) {
    setBusy(true);
    setError("");
    setNotice("");
    try {
      const session = await labReset(sessionId);
      setSessions((current) => replaceSession(current, session));
      setIsolation(null);
      setNotice("Lab reset removed containers, network, volumes and ports; transcript and code stay in the record.");
    } catch (caught) {
      setError(`Lab reset failed. ${describeError(caught)}`);
    } finally {
      setBusy(false);
    }
  }

  async function replayLab(sessionId: string) {
    setBusy(true);
    setError("");
    setNotice("");
    try {
      const session = await labReplay(sessionId);
      setSessions((current) => [
        session,
        ...current.map((item) => (item.id === sessionId ? { ...item, status: "replayed" } : item)),
      ]);
      setActiveSessionId(session.id);
      setIsolation(null);
      if (selectedRef.current === session.labId) setDetail(await labDetail(session.labId));
      setNotice(`Replay started with run ${session.runId}; the earlier session record is kept.`);
    } catch (caught) {
      setError(`Lab replay failed. ${describeError(caught)}`);
    } finally {
      setBusy(false);
    }
  }

  async function runExploit(sessionId: string) {
    setBusy(true);
    setError("");
    setNotice("");
    try {
      const session = await labRunExploit(sessionId);
      setSessions((current) => replaceSession(current, session));
      setNotice(session.result === "exploited" ? "Exploit works on the vulnerable target." : session.result === "patched_held" ? "Patched control held: marker absent and target healthy." : `Exploit check failed: ${session.resultDetail}`);
    } catch (caught) {
      setError(`Exploit run failed. ${describeError(caught)}`);
    } finally {
      setBusy(false);
    }
  }

  async function probeIsolation(sessionId: string) {
    setBusy(true);
    setError("");
    setNotice("");
    try {
      const report = await labProbeIsolation(sessionId);
      setIsolation(report);
      setSessions((current) =>
        current.map((session) =>
          session.id === sessionId
            ? { ...session, progress: { ...session.progress, isolationChecked: report.passed } }
            : session,
        ),
      );
      setNotice(report.passed ? "Isolation verified: no default route, public egress or capabilities." : "Isolation probe reported a problem; review the report.");
    } catch (caught) {
      setError(`Isolation probe failed. ${describeError(caught)}`);
    } finally {
      setBusy(false);
    }
  }

  async function cleanupOrphans() {
    setBusy(true);
    setError("");
    setNotice("");
    try {
      const report = await labCleanup();
      setNotice(report.detail);
      await refresh();
    } catch (caught) {
      setError(`Orphan cleanup failed. ${describeError(caught)}`);
    } finally {
      setBusy(false);
    }
  }

  async function saveTranscript(sessionId: string, transcript: string) {
    if (!transcript) return;
    try {
      const session = await labSaveTranscript(sessionId, transcript);
      setSessions((current) => replaceSession(current, session));
      setNotice("Lab terminal transcript saved to the session record.");
    } catch (caught) {
      setError(`Transcript save failed. ${describeError(caught)}`);
    }
  }

  async function markProgress(sessionId: string, step: string) {
    try {
      const session = await labMarkProgress(sessionId, step);
      setSessions((current) => replaceSession(current, session));
    } catch (caught) {
      setError(`Progress update failed. ${describeError(caught)}`);
    }
  }

  async function openShell(sessionId: string) {
    if (shellOpening) return;
    setShellOpening(true);
    setError("");
    setNotice("");
    try {
      const terminalId = await labShellOpen(sessionId, 100, 30);
      setShellSessionId(terminalId);
      setNotice("Target shell opened inside the disposable container.");
    } catch (caught) {
      setError(`Target shell did not open. ${describeError(caught)}`);
    } finally {
      setShellOpening(false);
    }
  }

  async function closeShell() {
    const terminalId = shellSessionId;
    setShellSessionId(null);
    if (!terminalId) return;
    try {
      await terminalClose(terminalId);
    } catch {
      return;
    }
  }

  function clearMessages() {
    setError("");
    setNotice("");
  }

  return {
    catalog,
    detail,
    detailLoading,
    selectedLabId,
    sessions,
    activeSessionId,
    isolation,
    shellSessionId,
    shellOpening,
    busy,
    loading,
    error,
    notice,
    open,
    refresh,
    selectLab,
    selectSession,
    pullImage,
    startLab,
    stopLab,
    restartLab,
    resetLab,
    replayLab,
    runExploit,
    probeIsolation,
    cleanupOrphans,
    saveTranscript,
    markProgress,
    openShell,
    closeShell,
    clearMessages,
  };
}
