import { fireEvent, render, screen, waitFor } from "@testing-library/react";
import { describe, expect, it, vi } from "vitest";
import type { ReportsController } from "../features/reports/useReports";
import type { ProjectReportView } from "../platform/api";
import { ReportsPage } from "./ReportsPage";

const report: ProjectReportView = {
  projectId: "scratch",
  format: "markdown",
  redacted: true,
  path: "/tmp/reports/project-scratch-share-100-0.md",
  content: "# Project evidence report\n\nRedacted share export\n\nSHA-256 evidence manifest",
  sha256: "a".repeat(64),
  evidenceCount: 3,
  generatedAt: 100,
};

function controller(overrides: Partial<ReportsController> = {}): ReportsController {
  return {
    report: null,
    building: false,
    error: "",
    notice: "",
    build: vi.fn(async () => undefined),
    clear: vi.fn(),
    ...overrides,
  };
}

function renderPage(reports: ReportsController) {
  return render(
    <ReportsPage
      controller={reports}
      projectId="scratch"
      projectName="Scratch"
      onBack={vi.fn()}
    />,
  );
}

describe("ReportsPage", () => {
  it("builds a redacted Markdown report by default", async () => {
    const reports = controller();
    renderPage(reports);
    const redact = screen.getByLabelText(/Redact handshake passphrases/i);
    expect(redact).toBeChecked();
    expect(screen.getByText("Redacted share export")).toBeInTheDocument();
    fireEvent.click(screen.getByRole("button", { name: /Build report/i }));
    await waitFor(() => expect(reports.build).toHaveBeenCalledWith("scratch", "markdown", true));
  });

  it("allows a local JSON report and shows the saved preview", () => {
    const reports = controller({ report });
    renderPage(reports);
    expect(screen.getByLabelText("Report content").textContent).toContain("Redacted share export");
    expect(screen.getByText("3 evidence items")).toBeInTheDocument();
    expect(screen.getByText(report.path)).toBeInTheDocument();
    expect(screen.getByText("aaaaaaaaaaaa…")).toBeInTheDocument();

    fireEvent.change(screen.getByLabelText("Format"), { target: { value: "json" } });
    fireEvent.click(screen.getByLabelText(/Redact handshake passphrases/i));
    expect(screen.getByText("Local unredacted")).toBeInTheDocument();
    fireEvent.click(screen.getByRole("button", { name: /Build report/i }));
    expect(reports.build).toHaveBeenCalledWith("scratch", "json", false);
  });

  it("shows an empty state and action error", () => {
    renderPage(controller({ error: "disk full" }));
    expect(screen.getByText("disk full")).toBeInTheDocument();
    expect(screen.getByText("No report generated")).toBeInTheDocument();
  });
});
