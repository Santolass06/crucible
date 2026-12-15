import { fireEvent, render, screen, waitFor } from "@testing-library/react";
import { describe, expect, it, vi } from "vitest";
import type { HydraController } from "../features/hydra/useHydra";
import type { HydraFinding, HydraPlan, HydraService, WordlistRecord } from "../platform/api";
import { HydraPage } from "./HydraPage";

const services: HydraService[] = [
  { id: "ssh", label: "SSH", defaultPort: 22 },
  { id: "ftp", label: "FTP", defaultPort: 21 },
];

const wordlists: WordlistRecord[] = [
  {
    id: "wl-1",
    name: "Lab passwords",
    path: "/tmp/wordlists/wl-1.txt",
    source: "import",
    sha256: "a".repeat(64),
    sizeBytes: 32,
    lineCount: 3,
    createdAt: 100,
  },
];

const plan: HydraPlan = {
  target: "127.0.0.1",
  service: "ssh",
  port: 22,
  tasks: 4,
  timeoutMs: 300000,
  args: ["-t", "4", "-f", "-I", "-l", "admin", "-p", "secret", "ssh://127.0.0.1:22"],
};

const finding: HydraFinding = {
  port: 22,
  service: "ssh",
  host: "127.0.0.1",
  login: "admin",
  password: "labpass",
};

function controller(overrides: Partial<HydraController> = {}): HydraController {
  return {
    services,
    wordlists,
    plan: null,
    findings: [],
    loading: false,
    planning: false,
    running: false,
    cancelling: false,
    jobId: null,
    error: "",
    notice: "",
    open: vi.fn(async () => undefined),
    planNow: vi.fn(async () => plan),
    run: vi.fn(async () => undefined),
    cancel: vi.fn(async () => undefined),
    handleJobExit: vi.fn(),
    reset: vi.fn(),
    ...overrides,
  };
}

function renderPage(hydra: HydraController) {
  return render(
    <HydraPage controller={hydra} projectId="scratch" projectName="Scratch" onBack={vi.fn()} />,
  );
}

describe("HydraPage", () => {
  it("validates the dialog and previews a redacted plan before running", async () => {
    const hydra = controller();
    renderPage(hydra);
    fireEvent.click(screen.getByRole("button", { name: /Run Hydra/i }));
    expect(screen.getByText("Enter a username or choose a username list.")).toBeInTheDocument();
    expect(hydra.run).not.toHaveBeenCalled();

    fireEvent.change(screen.getByLabelText("Username"), { target: { value: "admin" } });
    fireEvent.change(screen.getByLabelText("Password"), { target: { value: "secret" } });
    fireEvent.click(screen.getByRole("button", { name: /Preview plan/i }));
    await waitFor(() =>
      expect(hydra.planNow).toHaveBeenCalledWith({
        target: "127.0.0.1",
        service: "ssh",
        port: null,
        username: "admin",
        userlistId: null,
        password: "secret",
        wordlistId: null,
        tasks: 4,
        timeoutMs: 300000,
      }),
    );
    fireEvent.click(screen.getByRole("button", { name: /Run Hydra/i }));
    await waitFor(() =>
      expect(hydra.run).toHaveBeenCalledWith(
        {
          target: "127.0.0.1",
          service: "ssh",
          port: null,
          username: "admin",
          userlistId: null,
          password: "secret",
          wordlistId: null,
          tasks: 4,
          timeoutMs: 300000,
        },
        "scratch",
      ),
    );
  });

  it("renders a redacted planned command and parsed findings", () => {
    const hydra = controller({ plan, findings: [finding] });
    renderPage(hydra);
    const command = screen.getByText(/hydra -t 4 -f -I/);
    expect(command.textContent).toContain("-p [redacted]");
    expect(command.textContent).not.toContain("secret");
    expect(screen.getByText("labpass")).toBeInTheDocument();
    expect(screen.getByText("1 found")).toBeInTheDocument();
    expect(screen.getByLabelText("Hydra findings")).toBeInTheDocument();
  });

  it("rejects conflicting credential sources", () => {
    const hydra = controller();
    renderPage(hydra);
    fireEvent.change(screen.getByLabelText("Username"), { target: { value: "admin" } });
    fireEvent.change(screen.getByLabelText("Or username list"), { target: { value: "wl-1" } });
    fireEvent.change(screen.getByLabelText("Password"), { target: { value: "secret" } });
    fireEvent.click(screen.getByRole("button", { name: /Preview plan/i }));
    expect(screen.getByText("Choose either a username or a username list, not both.")).toBeInTheDocument();
    expect(hydra.planNow).not.toHaveBeenCalled();
  });
});
