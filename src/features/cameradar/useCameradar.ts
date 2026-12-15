import { useRef, useState } from "react";
import {
  cameradarExport,
  cameradarParseOutput,
  cameradarPlan,
  cancelJob,
  jobStdout,
  listJobs,
  runJob,
  type CameradarExportView,
  type CameradarPlan,
  type CameradarReport,
} from "../../platform/api";

function describeError(error: unknown): string {
  return error instanceof Error ? error.message : String(error);
}

export type CameradarController = {
  plan: CameradarPlan | null;
  report: CameradarReport | null;
  exported: CameradarExportView | null;
  planning: boolean;
  running: boolean;
  cancelling: boolean;
  exporting: boolean;
  jobId: string | null;
  error: string;
  notice: string;
  open: () => void;
  planNow: (target: string) => Promise<CameradarPlan | null>;
  run: (target: string, projectId?: string) => Promise<void>;
  cancel: () => Promise<void>;
  exportNow: (format: "markdown" | "json", redacted: boolean) => Promise<void>;
  handleJobExit: (jobId: string, exitCode: number | null) => void;
  reset: () => void;
};

export function useCameradar(onJobsChanged?: () => void): CameradarController {
  const [plan, setPlan] = useState<CameradarPlan | null>(null);
  const [report, setReport] = useState<CameradarReport | null>(null);
  const [exported, setExported] = useState<CameradarExportView | null>(null);
  const [planning, setPlanning] = useState(false);
  const [running, setRunning] = useState(false);
  const [cancelling, setCancelling] = useState(false);
  const [exporting, setExporting] = useState(false);
  const [jobId, setJobId] = useState<string | null>(null);
  const [error, setError] = useState("");
  const [notice, setNotice] = useState("");
  const activeJobRef = useRef<{ jobId: string; target: string } | null>(null);
  const jobsChanged = useRef(onJobsChanged);
  jobsChanged.current = onJobsChanged;

  function open() {
    setError("");
    setNotice("");
  }

  async function planNow(target: string) {
    setPlanning(true);
    setError("");
    setNotice("");
    try {
      const result = await cameradarPlan(target);
      setPlan(result);
      return result;
    } catch (caught) {
      setError(`Cameradar plan failed. ${describeError(caught)}`);
      return null;
    } finally {
      setPlanning(false);
    }
  }

  async function finish(jobIdToFinish: string, exitCode: number | null) {
    const active = activeJobRef.current;
    if (!active || active.jobId !== jobIdToFinish) return;
    activeJobRef.current = null;
    setRunning(false);
    try {
      const text = await jobStdout(jobIdToFinish, 4 * 1024 * 1024);
      const parsed = await cameradarParseOutput(active.target, text);
      setReport(parsed);
      setNotice(
        `Cameradar finished with exit code ${exitCode ?? "unknown"}; parsed ${parsed.cameras.length} camera${parsed.cameras.length === 1 ? "" : "s"} and ${parsed.credentials.length} credential${parsed.credentials.length === 1 ? "" : "s"}.`,
      );
    } catch (caught) {
      setError(`Cameradar output failed. ${describeError(caught)}`);
    }
    jobsChanged.current?.();
  }

  function handleJobExit(jobIdToFinish: string, exitCode: number | null) {
    void finish(jobIdToFinish, exitCode);
  }

  async function run(target: string, projectId?: string) {
    setPlanning(true);
    setError("");
    setNotice("");
    setReport(null);
    setExported(null);
    try {
      const nextPlan = await cameradarPlan(target);
      setPlan(nextPlan);
      setPlanning(false);
      const id = await runJob(
        { tool: "cameradar", args: nextPlan.args, timeout_ms: nextPlan.timeoutMs },
        projectId,
      );
      activeJobRef.current = { jobId: id, target: nextPlan.target };
      setJobId(id);
      setRunning(true);
      setNotice(`Cameradar started against ${nextPlan.target}.`);
      jobsChanged.current?.();
      const jobs = await listJobs(projectId, 50);
      const record = jobs.find((job) => job.id === id);
      if (record && record.status !== "running") {
        void finish(id, record.exitCode);
      }
    } catch (caught) {
      setError(`Cameradar did not start. ${describeError(caught)}`);
      setPlanning(false);
      setRunning(false);
    }
  }

  async function cancel() {
    const active = activeJobRef.current;
    if (!active) return;
    setCancelling(true);
    try {
      await cancelJob(active.jobId);
      activeJobRef.current = null;
      setRunning(false);
      setNotice("Cameradar job cancelled.");
      jobsChanged.current?.();
    } catch (caught) {
      setError(`Cameradar cancellation failed. ${describeError(caught)}`);
    } finally {
      setCancelling(false);
    }
  }

  async function exportNow(format: "markdown" | "json", redacted: boolean) {
    if (!report) return;
    setExporting(true);
    setError("");
    setNotice("");
    try {
      const view = await cameradarExport(report, format, redacted);
      setExported(view);
      setNotice(`Cameradar report saved to ${view.path}.`);
    } catch (caught) {
      setError(`Cameradar export failed. ${describeError(caught)}`);
    } finally {
      setExporting(false);
    }
  }

  function reset() {
    setPlan(null);
    setReport(null);
    setExported(null);
    setJobId(null);
    setError("");
    setNotice("");
  }

  return {
    plan,
    report,
    exported,
    planning,
    running,
    cancelling,
    exporting,
    jobId,
    error,
    notice,
    open,
    planNow,
    run,
    cancel,
    exportNow,
    handleJobExit,
    reset,
  };
}
