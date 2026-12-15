import { useRef, useState } from "react";
import {
  cancelJob,
  hydraParseOutput,
  hydraPlan,
  hydraServices,
  jobStdout,
  listJobs,
  runJob,
  wordlistList,
  type HydraFinding,
  type HydraPlan,
  type HydraRequest,
  type HydraService,
  type WordlistRecord,
} from "../../platform/api";

function describeError(error: unknown): string {
  return error instanceof Error ? error.message : String(error);
}

export type HydraController = {
  services: HydraService[];
  wordlists: WordlistRecord[];
  plan: HydraPlan | null;
  findings: HydraFinding[];
  loading: boolean;
  planning: boolean;
  running: boolean;
  cancelling: boolean;
  jobId: string | null;
  error: string;
  notice: string;
  open: () => Promise<void>;
  planNow: (request: HydraRequest) => Promise<HydraPlan | null>;
  run: (request: HydraRequest, projectId?: string) => Promise<void>;
  cancel: () => Promise<void>;
  handleJobExit: (jobId: string, exitCode: number | null) => void;
  reset: () => void;
};

export function useHydra(onJobsChanged?: () => void): HydraController {
  const [services, setServices] = useState<HydraService[]>([]);
  const [wordlists, setWordlists] = useState<WordlistRecord[]>([]);
  const [plan, setPlan] = useState<HydraPlan | null>(null);
  const [findings, setFindings] = useState<HydraFinding[]>([]);
  const [loading, setLoading] = useState(false);
  const [planning, setPlanning] = useState(false);
  const [running, setRunning] = useState(false);
  const [cancelling, setCancelling] = useState(false);
  const [jobId, setJobId] = useState<string | null>(null);
  const [error, setError] = useState("");
  const [notice, setNotice] = useState("");
  const activeJobRef = useRef<string | null>(null);
  const jobsChanged = useRef(onJobsChanged);
  jobsChanged.current = onJobsChanged;

  async function open() {
    setLoading(true);
    setError("");
    const [servicesResult, wordlistsResult] = await Promise.allSettled([
      hydraServices(),
      wordlistList(),
    ]);
    if (servicesResult.status === "fulfilled") {
      setServices(servicesResult.value);
    } else {
      setError(`Hydra services failed. ${describeError(servicesResult.reason)}`);
    }
    if (wordlistsResult.status === "fulfilled") setWordlists(wordlistsResult.value);
    setLoading(false);
  }

  async function planNow(request: HydraRequest) {
    setPlanning(true);
    setError("");
    setNotice("");
    try {
      const result = await hydraPlan(request);
      setPlan(result);
      return result;
    } catch (caught) {
      setError(`Hydra plan failed. ${describeError(caught)}`);
      return null;
    } finally {
      setPlanning(false);
    }
  }

  async function finish(jobIdToFinish: string, exitCode: number | null) {
    if (activeJobRef.current !== jobIdToFinish) return;
    activeJobRef.current = null;
    setRunning(false);
    try {
      const text = await jobStdout(jobIdToFinish, 4 * 1024 * 1024);
      const parsed = await hydraParseOutput(text);
      setFindings(parsed);
      setNotice(
        `Hydra finished with exit code ${exitCode ?? "unknown"}; ${parsed.length} credential result${parsed.length === 1 ? "" : "s"}.`,
      );
    } catch (caught) {
      setError(`Hydra output failed. ${describeError(caught)}`);
    }
    jobsChanged.current?.();
  }

  function handleJobExit(jobIdToFinish: string, exitCode: number | null) {
    void finish(jobIdToFinish, exitCode);
  }

  async function run(request: HydraRequest, projectId?: string) {
    setPlanning(true);
    setError("");
    setNotice("");
    setFindings([]);
    try {
      const nextPlan = await hydraPlan(request);
      setPlan(nextPlan);
      setPlanning(false);
      const id = await runJob(
        { tool: "hydra", args: nextPlan.args, timeout_ms: nextPlan.timeoutMs },
        projectId,
      );
      activeJobRef.current = id;
      setJobId(id);
      setRunning(true);
      setNotice(`Hydra started against ${nextPlan.target}:${nextPlan.port}.`);
      jobsChanged.current?.();
      const jobs = await listJobs(projectId, 50);
      const record = jobs.find((job) => job.id === id);
      if (record && record.status !== "running") {
        void finish(id, record.exitCode);
      }
    } catch (caught) {
      setError(`Hydra did not start. ${describeError(caught)}`);
      setPlanning(false);
      setRunning(false);
    }
  }

  async function cancel() {
    const id = activeJobRef.current;
    if (!id) return;
    setCancelling(true);
    try {
      await cancelJob(id);
      activeJobRef.current = null;
      setRunning(false);
      setNotice("Hydra job cancelled.");
      jobsChanged.current?.();
    } catch (caught) {
      setError(`Hydra cancellation failed. ${describeError(caught)}`);
    } finally {
      setCancelling(false);
    }
  }

  function reset() {
    setPlan(null);
    setFindings([]);
    setJobId(null);
    setError("");
    setNotice("");
  }

  return {
    services,
    wordlists,
    plan,
    findings,
    loading,
    planning,
    running,
    cancelling,
    jobId,
    error,
    notice,
    open,
    planNow,
    run,
    cancel,
    handleJobExit,
    reset,
  };
}
