import { fireEvent, render, screen, waitFor } from "@testing-library/react";
import { describe, expect, it, vi } from "vitest";
import type { MetasploitController } from "../features/msf/useMetasploit";
import type {
  MsfLabExercise,
  MsfLabSession,
  MsfModuleRecord,
  MsfModulesView,
  MsfPayloadRecord,
  MsfPreset,
  MsfSession,
  MsfvenomOptions,
  MsfvenomPlan,
} from "../platform/api";
import { MetasploitPage } from "./MetasploitPage";

const presets: MsfPreset[] = [
  {
    id: "service-recon",
    name: "Service recon",
    category: "Scanner",
    description: "Search scanner modules and inspect options before running a check.",
    commands: ["search auxiliary/scanner", "use auxiliary/scanner/http/http_version", "show options"],
    references: ["https://docs.metasploit.com/"],
  },
];

const options: MsfvenomOptions = {
  payloads: [
    { id: "linux/x64/meterpreter/reverse_tcp", label: "Linux x64 Meterpreter reverse TCP", needsHost: true },
  ],
  formats: [{ id: "elf", extension: "elf" }],
};

const plan: MsfvenomPlan = {
  payload: "linux/x64/meterpreter/reverse_tcp",
  format: "elf",
  lhost: "127.0.0.1",
  lport: 4444,
  args: [
    "-p",
    "linux/x64/meterpreter/reverse_tcp",
    "LHOST=127.0.0.1",
    "LPORT=4444",
    "-f",
    "elf",
    "-o",
    "/tmp/crucible-payloads/a.elf",
  ],
  outputPath: "/tmp/crucible-payloads/a.elf",
  timeoutMs: 180000,
};

const moduleView: MsfModulesView = {
  category: "exploits",
  modules: [
    {
      path: "exploit/windows/smb/ms17_010_eternalblue",
      disclosure: "2017-03-14",
      rank: "average",
      name: "MS17-010 EternalBlue",
    },
    {
      path: "exploit/linux/http/example",
      disclosure: "2024-01-02",
      rank: "excellent",
      name: "Example HTTP exploit",
    },
  ],
};

const session: MsfSession = {
  id: 7,
  name: "lab",
  kind: "shell x64/linux",
  information: "user @ lab (127.0.0.1)",
  connection: "127.0.0.1:4444 -> 127.0.0.1:50000",
};

const verifiedPayload: MsfPayloadRecord = {
  id: "msf-payload-1",
  projectId: "scratch",
  jobId: "job-1",
  payload: "linux/x64/meterpreter/reverse_tcp",
  format: "elf",
  lhost: "127.0.0.1",
  lport: 4444,
  path: "/tmp/crucible-payloads/a.elf",
  sha256: "a".repeat(64),
  sizeBytes: 128,
  status: "verified",
  createdAt: 100,
  verifiedAt: 200,
};

const installed: MsfModuleRecord = {
  id: "msf-mod-1",
  name: "custom.rb",
  kind: "exploits",
  relativePath: "exploits/custom/custom.rb",
  path: "/tmp/crucible-msf/modules/exploits/custom/custom.rb",
  sha256: "b".repeat(64),
  sourcePath: "/tmp/source/custom.rb",
  installedAt: 100,
};

const exercise: MsfLabExercise = {
  id: "http-version-scan",
  title: "HTTP version scan against the disposable target",
  difficulty: "T0",
  objective: "Use the module browser to find the HTTP version scanner.",
  targetLabel: "Disposable loopback HTTP fixture",
  steps: [
    {
      title: "Inspect the module",
      instruction: "Open the raw lab console and search first.",
      commands: ["search http_version", "use auxiliary/scanner/http/http_version"],
      expected: "The module loads.",
    },
    {
      title: "Run explicitly",
      instruction: "Review options, then run.",
      commands: ["set RHOSTS 127.0.0.1", "run"],
      expected: "The scanner reaches CrucibleLab on loopback.",
    },
  ],
  resetNote: "Reset clears the disposable target request state; the session transcript and these steps are kept.",
  references: ["https://docs.metasploit.com/"],
};

const labSession: MsfLabSession = {
  id: "msf-lab-1",
  projectId: "scratch",
  exerciseId: "http-version-scan",
  runId: "msf-run-1",
  targetHost: "127.0.0.1",
  targetPort: 45678,
  status: "active",
  transcript: "msf6 > use auxiliary/scanner/http/http_version",
  code: exercise.steps,
  createdAt: 100,
  updatedAt: 200,
  resetAt: null,
};

function controller(overrides: Partial<MetasploitController> = {}): MetasploitController {
  return {
    presets,
    modules: null,
    modulesLoading: false,
    sessions: [],
    sessionsLoading: false,
    payloadOptions: options,
    payloadPlan: null,
    payloads: [],
    payloadRunning: false,
    payloadVerifying: false,
    installWarning: "",
    installedModules: [],
    installing: false,
    exercises: [exercise],
    labSessions: [],
    labBusy: false,
    loading: false,
    error: "",
    notice: "",
    consoleSessionId: null,
    consoleProfile: null,
    consoleOpening: false,
    open: vi.fn(async () => undefined),
    loadModules: vi.fn(async () => undefined),
    loadSessions: vi.fn(async () => undefined),
    planPayload: vi.fn(async () => plan),
    runPayload: vi.fn(async () => undefined),
    verifyPayload: vi.fn(async () => undefined),
    handleJobExit: vi.fn(),
    installModule: vi.fn(async () => ({
      modules: [installed],
      warning: "User modules run with the same Metasploit privileges as msfconsole.",
    })),
    removeModule: vi.fn(async () => undefined),
    loadLabSessions: vi.fn(async () => undefined),
    startLab: vi.fn(async () => labSession),
    saveLabTranscript: vi.fn(async () => undefined),
    resetLab: vi.fn(async () => undefined),
    replayLab: vi.fn(async () => labSession),
    openConsole: vi.fn(async () => undefined),
    closeConsole: vi.fn(async () => undefined),
    clearMessages: vi.fn(),
    ...overrides,
  };
}

function renderPage(msf: MetasploitController, profile: "normal" | "lab" = "normal") {
  return render(
    <MetasploitPage
      controller={msf}
      projectId="scratch"
      projectName="Scratch"
      profile={profile}
      onProfileChange={vi.fn()}
      onBack={vi.fn()}
    />,
  );
}

describe("MetasploitPage normal profile", () => {
  it("states the Safety Mode separation and never auto-runs presets, modules or payloads", async () => {
    const msf = controller();
    renderPage(msf);
    expect(screen.getAllByText(/not gated by Safety Mode/i).length).toBeGreaterThan(0);
    expect(screen.getByText(/separate surfaces/i)).toBeInTheDocument();
    expect(screen.getAllByText("Service recon").length).toBeGreaterThan(0);
    expect(screen.getAllByText(/search auxiliary\/scanner/).length).toBeGreaterThan(0);
    expect(msf.openConsole).not.toHaveBeenCalled();
    expect(msf.loadModules).not.toHaveBeenCalled();
    expect(msf.runPayload).not.toHaveBeenCalled();
    expect(msf.installModule).not.toHaveBeenCalled();

    fireEvent.click(screen.getByRole("button", { name: /Open raw msfconsole/i }));
    await waitFor(() => expect(msf.openConsole).toHaveBeenCalledWith("normal"));
  });

  it("loads the live module browser and filters listed modules", async () => {
    const msf = controller({ modules: moduleView });
    renderPage(msf);
    fireEvent.change(screen.getByLabelText("Category"), { target: { value: "auxiliary" } });
    fireEvent.click(screen.getByRole("button", { name: /Load modules/i }));
    await waitFor(() => expect(msf.loadModules).toHaveBeenCalledWith("auxiliary"));
    expect(screen.getByText("2 of 2 exploits modules.")).toBeInTheDocument();
    fireEvent.change(screen.getByLabelText("Filter"), { target: { value: "example" } });
    expect(screen.getByText("exploit/linux/http/example")).toBeInTheDocument();
    expect(screen.queryByText("exploit/windows/smb/ms17_010_eternalblue")).not.toBeInTheDocument();
  });

  it("validates msfvenom fields, previews the argv and runs only on explicit action", async () => {
    const msf = controller();
    renderPage(msf);
    fireEvent.change(screen.getByLabelText("LPORT"), { target: { value: "0" } });
    fireEvent.click(screen.getByRole("button", { name: /Preview payload/i }));
    expect(screen.getByText("LPORT must be between 1 and 65535.")).toBeInTheDocument();
    expect(msf.planPayload).not.toHaveBeenCalled();

    fireEvent.change(screen.getByLabelText("LPORT"), { target: { value: "4444" } });
    fireEvent.click(screen.getByRole("button", { name: /Preview payload/i }));
    await waitFor(() =>
      expect(msf.planPayload).toHaveBeenCalledWith({
        payload: "linux/x64/meterpreter/reverse_tcp",
        format: "elf",
        lhost: "127.0.0.1",
        lport: 4444,
      }),
    );
    fireEvent.click(screen.getByRole("button", { name: /Generate payload/i }));
    await waitFor(() =>
      expect(msf.runPayload).toHaveBeenCalledWith(
        {
          payload: "linux/x64/meterpreter/reverse_tcp",
          format: "elf",
          lhost: "127.0.0.1",
          lport: 4444,
        },
        "scratch",
      ),
    );
  });

  it("renders planned msfvenom args, verified payload history and sessions", () => {
    const msf = controller({
      payloadPlan: plan,
      payloads: [verifiedPayload],
      sessions: [session],
    });
    renderPage(msf);
    expect(screen.getByText(/msfvenom -p linux\/x64\/meterpreter\/reverse_tcp/)).toBeInTheDocument();
    expect(screen.getByText(/LHOST=127.0.0.1/)).toBeInTheDocument();
    expect(screen.getByText("Verified")).toBeInTheDocument();
    expect(screen.getByText(/aaaaaaaaaaaaaaaa…/)).toBeInTheDocument();
    fireEvent.click(screen.getByRole("button", { name: /List sessions/i }));
    expect(msf.loadSessions).toHaveBeenCalled();
    expect(screen.getByText("shell x64/linux")).toBeInTheDocument();
    expect(screen.getAllByText(/127\.0\.0\.1:4444/).length).toBeGreaterThan(0);
    expect(screen.getByRole("button", { name: /Copy interact/i })).toBeInTheDocument();
  });

  it("requires an explicit module source and shows the warning plus installed path", async () => {
    const msf = controller();
    renderPage(msf);
    expect(screen.getByText(/Crucible does not filter, sandbox, preview, or control installed modules/i)).toBeInTheDocument();
    fireEvent.click(screen.getByRole("button", { name: /Install module/i }));
    expect(screen.getByText("Choose a module source folder, .rb file or .zip archive.")).toBeInTheDocument();
    expect(msf.installModule).not.toHaveBeenCalled();

    fireEvent.change(screen.getByLabelText("Source folder, .rb file or .zip archive"), {
      target: { value: "/tmp/source" },
    });
    fireEvent.click(screen.getByRole("button", { name: /Install module/i }));
    await waitFor(() => expect(msf.installModule).toHaveBeenCalledWith("/tmp/source", "exploits"));
  });

  it("renders installed modules with their private path and remove action", () => {
    const msf = controller({
      installedModules: [installed],
      installWarning: "Installed 1 module file. Nothing was run.",
    });
    renderPage(msf);
    expect(screen.getAllByText(/exploits\/custom\/custom\.rb/).length).toBeGreaterThanOrEqual(2);
    expect(screen.getByText("/tmp/crucible-msf/modules/exploits/custom/custom.rb")).toBeInTheDocument();
    expect(screen.getByText("Installed 1 module file. Nothing was run.")).toBeInTheDocument();
    fireEvent.click(screen.getByRole("button", { name: /Remove/i }));
    expect(msf.removeModule).toHaveBeenCalledWith("msf-mod-1");
  });
});

describe("MetasploitPage lab profile", () => {
  it("shows guided walkthrough, refuses a public target and starts the managed loopback target", async () => {
    const msf = controller();
    renderPage(msf, "lab");
    expect(screen.getByText(/separate from Safety Mode/i)).toBeInTheDocument();
    expect(screen.getByText(/search http_version/)).toBeInTheDocument();
    expect(screen.getByText(/The scanner reaches CrucibleLab on loopback/)).toBeInTheDocument();
    expect(msf.startLab).not.toHaveBeenCalled();

    fireEvent.change(screen.getByLabelText("Lab target host"), { target: { value: "8.8.8.8" } });
    fireEvent.click(screen.getByRole("button", { name: /Start exercise/i }));
    expect(screen.getByText(/only accepts the managed loopback target/i)).toBeInTheDocument();
    expect(msf.startLab).not.toHaveBeenCalled();

    fireEvent.change(screen.getByLabelText("Lab target host"), { target: { value: "wlo1" } });
    fireEvent.click(screen.getByRole("button", { name: /Start exercise/i }));
    expect(screen.getByText(/only accepts the managed loopback target/i)).toBeInTheDocument();
    expect(msf.startLab).not.toHaveBeenCalled();

    fireEvent.change(screen.getByLabelText("Lab target host"), { target: { value: "127.0.0.1" } });
    fireEvent.click(screen.getByRole("button", { name: /Start exercise/i }));
    await waitFor(() =>
      expect(msf.startLab).toHaveBeenCalledWith("http-version-scan", "scratch", "127.0.0.1", null),
    );
  });

  it("keeps transcript and code visible and wires reset and replay", async () => {
    const msf = controller({ labSessions: [labSession] });
    renderPage(msf, "lab");
    fireEvent.click(screen.getByRole("button", { name: /^Select$/ }));
    expect(screen.getAllByText("127.0.0.1:45678").length).toBeGreaterThan(0);
    expect(screen.getAllByText("msf-run-1").length).toBeGreaterThan(0);
    expect(screen.getByLabelText("Saved lab transcript").textContent).toContain("use auxiliary/scanner/http/http_version");
    expect(screen.getByText("2 steps")).toBeInTheDocument();
    fireEvent.click(screen.getByRole("button", { name: /Reset target/i }));
    await waitFor(() => expect(msf.resetLab).toHaveBeenCalledWith("msf-lab-1"));
    fireEvent.click(screen.getByRole("button", { name: /^Replay$/ }));
    await waitFor(() => expect(msf.replayLab).toHaveBeenCalledWith("msf-lab-1"));
  });
});
