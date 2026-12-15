import { useState } from "react";
import { reportBuild, type ProjectReportView } from "../../platform/api";

function describeError(error: unknown): string {
  return error instanceof Error ? error.message : String(error);
}

export type ReportsController = {
  report: ProjectReportView | null;
  building: boolean;
  error: string;
  notice: string;
  build: (
    projectId: string,
    format: "markdown" | "json",
    redacted: boolean,
  ) => Promise<void>;
  clear: () => void;
};

export function useReports(): ReportsController {
  const [report, setReport] = useState<ProjectReportView | null>(null);
  const [building, setBuilding] = useState(false);
  const [error, setError] = useState("");
  const [notice, setNotice] = useState("");

  async function build(projectId: string, format: "markdown" | "json", redacted: boolean) {
    setBuilding(true);
    setError("");
    setNotice("");
    try {
      const view = await reportBuild(projectId, format, redacted);
      setReport(view);
      setNotice(`Report saved to ${view.path}.`);
    } catch (caught) {
      setError(`Report build failed. ${describeError(caught)}`);
      setReport(null);
    } finally {
      setBuilding(false);
    }
  }

  function clear() {
    setReport(null);
    setError("");
    setNotice("");
  }

  return { report, building, error, notice, build, clear };
}
