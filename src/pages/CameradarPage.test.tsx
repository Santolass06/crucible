import { fireEvent, render, screen, waitFor } from "@testing-library/react";
import { describe, expect, it, vi } from "vitest";
import type { CameradarController } from "../features/cameradar/useCameradar";
import type { CameradarPlan, CameradarReport } from "../platform/api";
import { CameradarPage } from "./CameradarPage";

const plan: CameradarPlan = {
  target: "127.0.0.1",
  args: ["--targets", "127.0.0.1", "--ui", "plain"],
  timeoutMs: 600000,
};

const report: CameradarReport = {
  target: "127.0.0.1",
  cameras: ["rtsp://127.0.0.1:8554/live"],
  credentials: [{ camera: "rtsp://127.0.0.1:8554/live", username: "admin", password: "camerapass" }],
};

function controller(overrides: Partial<CameradarController> = {}): CameradarController {
  return {
    plan: null,
    report: null,
    exported: null,
    planning: false,
    running: false,
    cancelling: false,
    exporting: false,
    jobId: null,
    error: "",
    notice: "",
    open: vi.fn(),
    planNow: vi.fn(async () => plan),
    run: vi.fn(async () => undefined),
    cancel: vi.fn(async () => undefined),
    exportNow: vi.fn(async () => undefined),
    handleJobExit: vi.fn(),
    reset: vi.fn(),
    ...overrides,
  };
}

function renderPage(cameradar: CameradarController) {
  return render(
    <CameradarPage
      controller={cameradar}
      projectId="scratch"
      projectName="Scratch"
      onBack={vi.fn()}
    />,
  );
}

describe("CameradarPage", () => {
  it("validates the target and previews/runs the planned scan", async () => {
    const cameradar = controller();
    renderPage(cameradar);
    fireEvent.change(screen.getByLabelText("Target"), { target: { value: "127.0.0.1/24" } });
    fireEvent.click(screen.getByRole("button", { name: /Preview plan/i }));
    expect(screen.getByText("Enter a valid IPv4 address or hostname.")).toBeInTheDocument();
    expect(cameradar.planNow).not.toHaveBeenCalled();

    fireEvent.change(screen.getByLabelText("Target"), { target: { value: "127.0.0.1" } });
    fireEvent.click(screen.getByRole("button", { name: /Preview plan/i }));
    await waitFor(() => expect(cameradar.planNow).toHaveBeenCalledWith("127.0.0.1"));
    fireEvent.click(screen.getByRole("button", { name: /Run Cameradar/i }));
    await waitFor(() => expect(cameradar.run).toHaveBeenCalledWith("127.0.0.1", "scratch"));
  });

  it("shows parsed findings and exports redacted by default", async () => {
    const cameradar = controller({
      plan,
      report,
      exported: {
        format: "markdown",
        redacted: true,
        path: "/tmp/cameradar-report.md",
        content: "# Cameradar report\n\n[redacted]",
        sha256: "a".repeat(64),
      },
    });
    renderPage(cameradar);
    expect(screen.getAllByText("rtsp://127.0.0.1:8554/live").length).toBeGreaterThan(0);
    expect(screen.getByText("camerapass")).toBeInTheDocument();
    const redact = screen.getByLabelText(/Redact usernames and passwords/i);
    expect(redact).toBeChecked();
    fireEvent.click(screen.getByRole("button", { name: /Export report/i }));
    await waitFor(() => expect(cameradar.exportNow).toHaveBeenCalledWith("markdown", true));
    expect(screen.getByText("Redacted export")).toBeInTheDocument();
    expect(screen.getByText("/tmp/cameradar-report.md")).toBeInTheDocument();

    fireEvent.click(redact);
    fireEvent.change(screen.getByLabelText("Format"), { target: { value: "json" } });
    fireEvent.click(screen.getByRole("button", { name: /Export report/i }));
    await waitFor(() => expect(cameradar.exportNow).toHaveBeenCalledWith("json", false));
  });
});
