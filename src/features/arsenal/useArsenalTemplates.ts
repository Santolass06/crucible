import { useRef, useState } from "react";
import {
  arsenalPlan,
  arsenalRun,
  arsenalRuns,
  arsenalTemplates,
  type ArsenalPlan,
  type ArsenalRunRecord,
  type ArsenalTemplate,
} from "../../platform/api";

function describeError(error: unknown): string {
  return error instanceof Error ? error.message : String(error);
}

export type ArsenalTemplatesController = {
  templates: ArsenalTemplate[];
  runs: ArsenalRunRecord[];
  loading: boolean;
  busy: boolean;
  error: string;
  notice: string;
  open: (projectId?: string) => Promise<void>;
  plan: (templateId: string, values: Record<string, string>) => Promise<ArsenalPlan | null>;
  run: (
    templateId: string,
    values: Record<string, string>,
    confirmed: boolean,
    projectId?: string,
  ) => Promise<ArsenalRunRecord | null>;
  clearMessages: () => void;
};

export function useArsenalTemplates(onJobsChanged?: () => void): ArsenalTemplatesController {
  const [templates, setTemplates] = useState<ArsenalTemplate[]>([]);
  const [runs, setRuns] = useState<ArsenalRunRecord[]>([]);
  const [loading, setLoading] = useState(false);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const [notice, setNotice] = useState("");
  const sequence = useRef(0);
  const jobsChanged = useRef(onJobsChanged);
  jobsChanged.current = onJobsChanged;

  async function open(projectId?: string) {
    const current = sequence.current + 1;
    sequence.current = current;
    setLoading(true);
    setError("");
    const [templatesResult, runsResult] = await Promise.allSettled([
      arsenalTemplates(),
      arsenalRuns(projectId, 20),
    ]);
    if (current !== sequence.current) return;
    if (templatesResult.status === "fulfilled") {
      setTemplates(templatesResult.value);
    } else {
      setTemplates([]);
      setError(`Arsenal templates failed. ${describeError(templatesResult.reason)}`);
    }
    if (runsResult.status === "fulfilled") {
      setRuns(runsResult.value);
    } else {
      setRuns([]);
      if (templatesResult.status === "fulfilled") {
        setError(`Arsenal history failed. ${describeError(runsResult.reason)}`);
      }
    }
    setLoading(false);
  }

  async function plan(templateId: string, values: Record<string, string>) {
    setError("");
    setNotice("");
    try {
      const result = await arsenalPlan(templateId, values);
      setNotice(`Resolved ${result.name}: review the command, then confirm to run.`);
      return result;
    } catch (caught) {
      setError(`Arsenal plan failed. ${describeError(caught)}`);
      return null;
    }
  }

  async function run(
    templateId: string,
    values: Record<string, string>,
    confirmed: boolean,
    projectId?: string,
  ) {
    setBusy(true);
    setError("");
    setNotice("");
    try {
      const record = await arsenalRun(templateId, values, confirmed, projectId);
      setRuns((current) => [record, ...current.filter((item) => item.id !== record.id)].slice(0, 20));
      setNotice(`“${record.name}” started as job ${record.jobId}.`);
      jobsChanged.current?.();
      return record;
    } catch (caught) {
      setError(`Arsenal run failed. ${describeError(caught)}`);
      return null;
    } finally {
      setBusy(false);
    }
  }

  function clearMessages() {
    setError("");
    setNotice("");
  }

  return {
    templates,
    runs,
    loading,
    busy,
    error,
    notice,
    open,
    plan,
    run,
    clearMessages,
  };
}
