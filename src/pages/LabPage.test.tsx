import { cleanup, fireEvent, render, screen, waitFor } from "@testing-library/react";
import { describe, expect, it, vi } from "vitest";
import type { LabController } from "../features/lab/useLab";
import type {
  LabCatalogEntry,
  LabCatalogView,
  LabDetailView,
  LabImagePlan,
  LabSessionView,
} from "../platform/api";
import { LabPage } from "./LabPage";

const reflected: LabCatalogEntry = {
  id: "reflected-xss",
  source: "embedded",
  version: null,
  userSuppliedMedia: false,
  licenseNotice: null,
  title: "Reflected XSS: output encoding at the sink",
  conceptId: "web.xss.reflected",
  track: "Web & API",
  tier: "T1",
  catalogTier: 1,
  difficulty: "beginner",
  effort: "S",
  timeMinutes: 30,
  recommended: true,
  prerequisites: [],
  cves: [],
  cvss: null,
  kev: false,
  category: "web",
  summary: "A search page reflects the query without encoding.",
  destructive: "none",
  crashExpected: false,
  warning: null,
  targetKind: "build",
  runtimeState: "ready",
  runtimeNote: "Rootless Podman 6.2.1 is available.",
};

const php2shell: LabCatalogEntry = {
  id: "php2shell",
  source: "embedded",
  version: null,
  userSuppliedMedia: false,
  licenseNotice: null,
  title: "PHP2Shell: worker state after an OOM longjmp",
  conceptId: "web.memory.php2shell",
  track: "Web & API",
  tier: "T2",
  catalogTier: 1,
  difficulty: "advanced",
  effort: "M",
  timeMinutes: 90,
  recommended: false,
  prerequisites: [],
  cves: ["CVE-2026-109618"],
  cvss: 9.8,
  kev: true,
  category: "web",
  summary: "An OOM longjmp leaves PHP request state stale across worker reuse.",
  destructive: "availability",
  crashExpected: true,
  warning: "The exploit intentionally exhausts target memory and can kill Apache children.",
  targetKind: "image",
  runtimeState: "ready",
  runtimeNote: "Rootless Podman 6.2.1 is available.",
};

const catalog: LabCatalogView = {
  host: {
    arch: "amd64",
    cpus: 8,
    memoryMb: 16384,
    cpuBudget: 6,
    memoryBudgetMb: 12288,
    podmanVersion: "6.2.1",
    podmanAvailable: true,
  },
  labs: [reflected, php2shell],
  paths: [
    {
      id: "web-fundamentals",
      name: "Web fundamentals",
      track: "Web & API",
      description: "Output encoding and query handling first.",
      labs: ["reflected-xss", "php2shell"],
    },
  ],
};

function imagePlan(overrides: Partial<LabImagePlan> = {}): LabImagePlan {
  return {
    labId: "reflected-xss",
    variant: "vulnerable",
    kind: "image",
    reference: "docker.io/library/php@sha256:60111400ff77bdc44fa79b4f072afe49a42abba71e0846ad496be4761dc9c11a",
    digest: "sha256:60111400ff77bdc44fa79b4f072afe49a42abba71e0846ad496be4761dc9c11a",
    local: false,
    approved: false,
    baseReference: null,
    baseDigest: null,
    baseLocal: false,
    built: false,
    canPull: true,
    canStart: false,
    note: "Image is not local; review the pinned digest and approve the pull.",
    ...overrides,
  };
}

const builtPlan = imagePlan({
  kind: "build",
  reference: "localhost/crucible-lab-reflected-xss-vulnerable:local",
  digest: null,
  approved: true,
  baseReference: "docker.io/library/python@sha256:cacea6413405af7efdaae645a67f890109dc8a3b5f138162491a2e56e87306a8",
  baseDigest: "sha256:cacea6413405af7efdaae645a67f890109dc8a3b5f138162491a2e56e87306a8",
  baseLocal: true,
  canPull: false,
  canStart: true,
  note: "Pinned base image is local; start builds this variant offline with --pull=never.",
});

const detail: LabDetailView = {
  entry: reflected,
  manifest: {
    schema: "crucible.lab/v1",
    id: "reflected-xss",
    title: reflected.title,
    conceptId: reflected.conceptId,
    track: "Web & API",
    tier: "T1",
    catalogTier: 1,
    difficulty: "beginner",
    effort: "S",
    timeMinutes: 30,
    recommended: true,
    prerequisites: [],
    cves: [],
    cvss: null,
    kev: false,
    category: "web",
    summary: reflected.summary,
    destructive: "none",
    crashExpected: false,
    warning: null,
    blastRadius: "Only the disposable target container on its internal lab network.",
    licensePolicy: "original",
    licenses: { target: "GPL-3.0", exploit: "GPL-3.0", redistributable: true, notes: "original" },
    requires: { userSuppliedMedia: false, licenseNotice: null },
    tests: ["T1", "T2", "T3", "T4", "T5", "T7"],
    target: {
      type: "container",
      runtime: "podman",
      arch: ["amd64", "arm64"],
      kind: "build",
      image: null,
      patchedImage: null,
      patchedRecipe: null,
      baseImage: "docker.io/library/python@sha256:cacea6413405af7efdaae645a67f890109dc8a3b5f138162491a2e56e87306a8",
      patchedBaseImage: null,
      containerfile: "target/Containerfile",
      buildArgs: { VARIANT: "vulnerable" },
      patchedBuildArgs: { VARIANT: "patched" },
      containerPort: 8080,
      health: { type: "http", path: "/", expectStatus: 200, timeoutSec: 60 },
      shell: ["/bin/sh"],
    },
    network: { internal: true, egress: "deny", publish: "loopback", dns: false, subnetPool: "10.42.0.0/16" },
    limits: {
      cpus: 0.5,
      minCpus: 0.25,
      memoryMb: 192,
      minMemoryMb: 128,
      memorySwapMb: 192,
      pids: 128,
      nofile: 1024,
      diskMb: 64,
      runtimeMaxSec: 600,
      stopTimeoutSec: 2,
    },
    attacker: {
      image: "docker.io/library/python@sha256:cacea6413405af7efdaae645a67f890109dc8a3b5f138162491a2e56e87306a8",
      command: ["python3", "-"],
      cpus: 0.5,
      memoryMb: 192,
      pids: 128,
      timeoutSec: 60,
    },
    reset: {
      strategy: "recreate",
      wipeVolumes: true,
      verify: ["no_containers", "no_network", "no_ports", "no_volumes", "no_processes"],
    },
    content: {
      briefing: "README.md",
      walkthrough: "README.md",
      exploit: "exploit/exploit.py",
      patch: "patch.md",
      detect: "detect.md",
      expected: "expected.json",
    },
  },
  expected: {
    vulnerable: { marker: "CRUCIBLE_XSS_MARKER", maxAttempts: 2, timeoutSec: 60 },
    patched: { markerAbsent: true, targetHealthy: true },
    reset: { portsClosed: true, containersGone: true, networkGone: true, volumesGone: true },
    limits: { memoryMb: 192, pids: 128, hostLoadMax: 4.0 },
  },
  readme: "Briefing for reflected XSS.",
  patch: "Patch escapes at the output sink.",
  detect: "Detection looks for the raw markup in the response.",
  exploit: "def assert_target_allowed():\n    return True\nprint('CRUCIBLE_XSS_MARKER')",
  containerfile: "FROM python\nARG VARIANT=vulnerable\n",
  images: {
    vulnerable: builtPlan,
    patched: { ...builtPlan, variant: "patched", reference: "localhost/crucible-lab-reflected-xss-patched:local" },
    attacker: { ...builtPlan, variant: "attacker", reference: "python-image" },
  },
  source: "embedded",
  version: null,
  author: null,
  signatureStatus: null,
  editable: false,
  userSuppliedMedia: false,
  licenseNotice: null,
  licenseAcknowledged: true,
  files: [],
};

const pendingDetail: LabDetailView = {
  ...detail,
  entry: php2shell,
  manifest: {
    ...detail.manifest,
    id: php2shell.id,
    title: php2shell.title,
    destructive: "availability",
    crashExpected: true,
    warning: php2shell.warning,
  },
  expected: { ...detail.expected, vulnerable: { marker: "CRUCIBLE_PHP2SHELL_MARKER", maxAttempts: 2, timeoutSec: 120 } },
  images: {
    vulnerable: imagePlan({ labId: "php2shell" }),
    patched: {
      labId: "php2shell",
      variant: "patched",
      kind: "image",
      reference: null,
      digest: null,
      local: false,
      approved: false,
      baseReference: null,
      baseDigest: null,
      baseLocal: false,
      built: false,
      canPull: false,
      canStart: false,
      note: "No pinned patched image is published for this lab; build the patched control from patch.md and pin it by digest.",
    },
    attacker: imagePlan({ labId: "php2shell", variant: "attacker", local: true, canPull: false, canStart: true }),
  },
};

const activeSession: LabSessionView = {
  id: "lab-1",
  projectId: "scratch",
  labId: "reflected-xss",
  variant: "vulnerable",
  runId: "lab-run-1",
  status: "running",
  result: "none",
  networkName: "crucible-lab-reflected-xss-abc",
  containerName: "crucible-lab-reflected-xss-abc-target",
  nftTable: "crucible_abc",
  imageRef: "localhost/crucible-lab-reflected-xss-vulnerable:local",
  subnet: "10.42.100.0/24",
  targetIp: "10.42.100.1",
  targetHost: "127.0.0.1",
  targetPort: 49152,
  limits: { cpus: 0.5, memoryMb: 192, pids: 128, nofile: 1024, diskMb: 64, runtimeMaxSec: 600, stopTimeoutSec: 2 },
  transcript: "",
  progress: {
    briefing: false,
    targetStarted: true,
    exploitRun: false,
    patchedControl: false,
    reset: false,
    isolationChecked: false,
  },
  resultDetail: "",
  createdAt: 100,
  updatedAt: 100,
  resetAt: null,
  replayedFrom: null,
};

function controller(overrides: Partial<LabController> = {}): LabController {
  return {
    catalog,
    detail,
    detailLoading: false,
    selectedLabId: "reflected-xss",
    sessions: [activeSession],
    packages: [],
    activeSessionId: "lab-1",
    isolation: null,
    shellSessionId: null,
    shellOpening: false,
    busy: false,
    loading: false,
    error: "",
    notice: "",
    open: vi.fn(async () => undefined),
    refresh: vi.fn(async () => undefined),
    selectLab: vi.fn(async () => undefined),
    selectSession: vi.fn(async () => undefined),
    pullImage: vi.fn(async () => undefined),
    startLab: vi.fn(async () => activeSession),
    stopLab: vi.fn(async () => undefined),
    restartLab: vi.fn(async () => undefined),
    resetLab: vi.fn(async () => undefined),
    replayLab: vi.fn(async () => undefined),
    runExploit: vi.fn(async () => undefined),
    probeIsolation: vi.fn(async () => undefined),
    cleanupOrphans: vi.fn(async () => undefined),
    saveTranscript: vi.fn(async () => undefined),
    markProgress: vi.fn(async () => undefined),
    openShell: vi.fn(async () => undefined),
    closeShell: vi.fn(async () => undefined),
    acknowledgeMedia: vi.fn(async () => undefined),
    authorCreate: vi.fn(async () => null),
    authorSaveFile: vi.fn(async () => undefined),
    exportPackage: vi.fn(async () => null),
    previewPackage: vi.fn(async () => null),
    importPackage: vi.fn(async () => null),
    removePackage: vi.fn(async () => undefined),
    clearMessages: vi.fn(),
    ...overrides,
  };
}

function renderPage(lab: LabController) {
  return render(
    <LabPage
      controller={lab}
      safetyMode="safe"
      projectId="scratch"
      projectName="Scratch"
      onOpenMsfLab={vi.fn()}
    />,
  );
}

describe("LabPage", () => {
  it("states the Safety Mode separation, shows the local disposable banner and opens the Metasploit lab profile", () => {
    const lab = controller();
    renderPage(lab);
    expect(screen.getByText(/no real device is contacted/i)).toBeInTheDocument();
    expect(screen.getAllByText(/Safety Mode never hides, stops, or gates a lab/i).length).toBeGreaterThan(0);
    expect(screen.getAllByText(/separate surface from Safety Mode/i).length).toBeGreaterThan(0);
    fireEvent.click(screen.getByRole("button", { name: /Open MSF lab profile/i }));
    expect(lab.startLab).not.toHaveBeenCalled();
    expect(lab.runExploit).not.toHaveBeenCalled();
  });

  it("renders catalog paths, filters labs and selects a lab card", () => {
    const lab = controller();
    renderPage(lab);
    expect(screen.getByText("Web fundamentals")).toBeInTheDocument();
    expect(screen.getAllByText(/Reflected XSS: output encoding at the sink/).length).toBeGreaterThan(0);
    expect(screen.getAllByText(/PHP2Shell: worker state after an OOM longjmp/).length).toBeGreaterThan(0);
    fireEvent.change(screen.getByLabelText("Tier"), { target: { value: "T2" } });
    expect(screen.queryByRole("button", { name: "lab card reflected-xss" })).not.toBeInTheDocument();
    expect(screen.getByRole("button", { name: "lab card php2shell" })).toBeInTheDocument();
    fireEvent.change(screen.getByLabelText("Tier"), { target: { value: "" } });
    fireEvent.change(screen.getByLabelText("Search"), { target: { value: "cve-2026" } });
    expect(screen.getByRole("button", { name: "lab card php2shell" })).toBeInTheDocument();
    expect(screen.queryByRole("button", { name: "lab card reflected-xss" })).not.toBeInTheDocument();
    fireEvent.click(screen.getByRole("button", { name: "lab card php2shell" }));
    expect(lab.selectLab).toHaveBeenCalledWith("php2shell");
  });

  it("shows destructive badges, requires digest review before pull and explains missing patched recipes", () => {
    const lab = controller({ detail: pendingDetail, selectedLabId: "php2shell", activeSessionId: null });
    renderPage(lab);
    expect(screen.getAllByText(/Availability impact/).length).toBeGreaterThan(0);
    expect(screen.getAllByText(/exhausts target memory/i).length).toBeGreaterThan(0);
    expect(screen.getAllByText(/No pinned image/).length).toBeGreaterThan(0);
    expect(screen.getByText(/build the patched control from patch.md/i)).toBeInTheDocument();
    const start = screen.getByRole("button", { name: /Start vulnerable target/i });
    expect(start).toBeDisabled();
    const pull = screen.getByRole("button", { name: /Approve & pull/i });
    expect(pull).toBeDisabled();
    fireEvent.click(screen.getByLabelText(/I reviewed the pinned digest/i));
    expect(pull).not.toBeDisabled();
    fireEvent.click(pull);
    expect(lab.pullImage).toHaveBeenCalledWith(
      "php2shell",
      "vulnerable",
      "sha256:60111400ff77bdc44fa79b4f072afe49a42abba71e0846ad496be4761dc9c11a",
      true,
    );
    expect(lab.startLab).not.toHaveBeenCalled();
  });

  it("starts targets only on action and drives the workbench lifecycle", async () => {
    const lab = controller();
    renderPage(lab);
    fireEvent.click(screen.getByRole("button", { name: /Start vulnerable target/i }));
    await waitFor(() => expect(lab.startLab).toHaveBeenCalledWith("reflected-xss", "vulnerable", "scratch"));
    fireEvent.click(screen.getByRole("button", { name: /Start patched control/i }));
    await waitFor(() => expect(lab.startLab).toHaveBeenCalledWith("reflected-xss", "patched", "scratch"));
    expect(screen.getAllByText("lab-run-1").length).toBeGreaterThan(0);
    expect(screen.getAllByText(/127\.0\.0\.1:49152/).length).toBeGreaterThan(0);
    fireEvent.click(screen.getByRole("button", { name: /Run exploit/i }));
    expect(lab.runExploit).toHaveBeenCalledWith("lab-1");
    fireEvent.click(screen.getByRole("button", { name: /Verify isolation/i }));
    expect(lab.probeIsolation).toHaveBeenCalledWith("lab-1");
    fireEvent.click(screen.getByRole("button", { name: /Open target shell/i }));
    expect(lab.openShell).toHaveBeenCalledWith("lab-1");
    fireEvent.click(screen.getByRole("button", { name: /Mark briefing read/i }));
    expect(lab.markProgress).toHaveBeenCalledWith("lab-1", "briefing");
    fireEvent.click(screen.getAllByRole("button", { name: /^Reset$/ })[0]);
    expect(lab.resetLab).toHaveBeenCalledWith("lab-1");
    fireEvent.click(screen.getAllByRole("button", { name: /Replay/i })[0]);
    expect(lab.replayLab).toHaveBeenCalledWith("lab-1");
    fireEvent.click(screen.getByRole("button", { name: /Stop/i }));
    expect(lab.stopLab).toHaveBeenCalledWith("lab-1");
  });

  it("switches the code viewer tabs and renders isolation report and session history", () => {
    const report = {
      sessionId: "lab-1",
      gatewayBlocked: true,
      publicBlocked: true,
      metadataBlocked: true,
      dnsBlocked: true,
      capsDropped: true,
      noHostMounts: true,
      noPodmanSocket: true,
      noPrivileged: true,
      noHostNetwork: true,
      loopbackPublished: true,
      memoryLimited: true,
      pidsLimited: true,
      passed: true,
      detail: "stdout=gateway=blocked public=blocked",
    };
    const lab = controller({ isolation: report });
    renderPage(lab);
    expect(screen.getByText(/def assert_target_allowed/)).toBeInTheDocument();
    expect(screen.getByText(/Briefing for reflected XSS/)).toBeInTheDocument();
    fireEvent.click(screen.getByRole("tab", { name: "Patch" }));
    expect(screen.getByText(/Patch escapes at the output sink/)).toBeInTheDocument();
    fireEvent.click(screen.getByRole("tab", { name: "Detection" }));
    expect(screen.getByText(/Detection looks for the raw markup/)).toBeInTheDocument();
    fireEvent.click(screen.getByRole("tab", { name: "Target build" }));
    expect(screen.getByText(/ARG VARIANT=vulnerable/)).toBeInTheDocument();
    expect(screen.getAllByText("Gateway blocked").length).toBeGreaterThan(0);
    expect(screen.getByText(/stdout=gateway=blocked/)).toBeInTheDocument();
    fireEvent.click(screen.getByRole("button", { name: /Select/ }));
    expect(lab.selectSession).toHaveBeenCalledWith("lab-1");
  });

  it("does not show another lab's active session in the workbench", () => {
    const lab = controller({ detail: pendingDetail, selectedLabId: "php2shell" });
    renderPage(lab);
    expect(screen.queryByRole("button", { name: /Run exploit/i })).not.toBeInTheDocument();
    expect(screen.getByText(/No session selected/i)).toBeInTheDocument();
    expect(screen.getByText(/CRUCIBLE_PHP2SHELL_MARKER/)).toBeInTheDocument();
  });

  it("wires cleanup, refresh and survives a runtime-missing host state", () => {
    const lab = controller({
      catalog: {
        ...catalog,
        host: { ...catalog.host, podmanVersion: null, podmanAvailable: false },
        labs: catalog.labs.map((entry) => ({ ...entry, runtimeState: "runtime-missing", runtimeNote: "Install Podman" })),
      },
    });
    renderPage(lab);
    expect(screen.getByText("Not installed")).toBeInTheDocument();
    expect(screen.getAllByText(/runtime-missing/).length).toBeGreaterThan(0);
    fireEvent.click(screen.getByRole("button", { name: /Clean up orphans/i }));
    expect(lab.cleanupOrphans).toHaveBeenCalled();
    fireEvent.click(screen.getByRole("button", { name: /Refresh/i }));
    expect(lab.refresh).toHaveBeenCalledWith("scratch");
  });

  it("gates user-supplied licensed media behind the licence acknowledgement", () => {
    const notice = "Proprietary image; supply both pinned images locally.";
    const supplied: LabDetailView = {
      ...detail,
      entry: {
        ...reflected,
        id: "teamcity-bypass",
        title: "TeamCity bypass",
        userSuppliedMedia: true,
        licenseNotice: notice,
      },
      userSuppliedMedia: true,
      licenseNotice: notice,
      licenseAcknowledged: false,
    };
    const lab = controller({ detail: supplied, selectedLabId: "teamcity-bypass" });
    renderPage(lab);
    expect(screen.getAllByText(/User-supplied licensed media/i).length).toBeGreaterThan(0);
    expect(screen.getByText(notice)).toBeInTheDocument();
    expect(screen.getByRole("button", { name: /Start vulnerable target/i })).toBeDisabled();
    fireEvent.click(screen.getByRole("button", { name: /Acknowledge licence and local media/i }));
    expect(lab.acknowledgeMedia).toHaveBeenCalledWith("teamcity-bypass");
    cleanup();
    const acknowledged = controller({
      detail: { ...supplied, licenseAcknowledged: true },
      selectedLabId: "teamcity-bypass",
    });
    renderPage(acknowledged);
    expect(screen.getByText(/Licence acknowledged/i)).toBeInTheDocument();
    expect(screen.getByRole("button", { name: /Start vulnerable target/i })).not.toBeDisabled();
  });

  it("creates edits and exports authored labs and inspects packages before import", async () => {
    const authored: LabDetailView = {
      ...detail,
      entry: { ...reflected, id: "my-first-lab", title: "My first lab", source: "authored", version: "0.1.0" },
      source: "authored",
      version: "0.1.0",
      author: "local author",
      signatureStatus: "unsigned",
      editable: true,
      files: [
        { name: "lab.json", content: "{}" },
        { name: "README.md", content: "# My first lab" },
      ],
    };
    const preview = {
      path: "/tmp/import-one.crucible",
      sha256: "22".repeat(32),
      sizeBytes: 2048,
      manifest: {
        schema: "crucible.lab-package/v1",
        version: "1.0.0",
        title: "Imported package",
        author: "Teacher",
        license: "GPL-3.0-or-later",
        minAppVersion: "0.1.0",
        runtime: "podman",
        labs: [{ id: "import-one", version: "1.0.0", title: "Imported lab" }],
        signerPublicKey: null,
      },
      labs: [
        {
          id: "import-one",
          version: "1.0.0",
          title: "Imported lab",
          conceptId: "web.authoring.import-one",
          track: "Web & API",
          tier: "T1",
          destructive: "none",
          userSuppliedMedia: false,
        },
      ],
      files: ["manifest.json", "checksums.sha256", "labs/import-one/lab.json"],
      signatureStatus: "unsigned",
      signerPublicKey: null,
      signerFingerprint: null,
      keyPinned: false,
    };
    const lab = controller({
      detail: authored,
      selectedLabId: "my-first-lab",
      packages: [
        {
          labId: "my-first-lab",
          version: "0.1.0",
          title: "My first lab",
          author: "local author",
          license: "GPL-3.0-or-later",
          packageSha256: "00".repeat(32),
          signerPublicKey: null,
          signatureStatus: "unsigned",
          source: "authored",
          installedAt: 100,
        },
      ],
      previewPackage: vi.fn(async () => preview),
      exportPackage: vi.fn(async () => ({
        path: "/tmp/crucible-demo/my-first-lab-1.0.0.crucible",
        sha256: "11".repeat(32),
        sizeBytes: 2048,
        signed: true,
        signerPublicKey: "ab".repeat(32),
        signerFingerprint: "0123456789abcdef",
        manifest: {
          ...preview.manifest,
          title: "My first lab",
          labs: [{ id: "my-first-lab", version: "1.0.0", title: "My first lab" }],
          signerPublicKey: "ab".repeat(32),
        },
      })),
    });
    renderPage(lab);
    fireEvent.change(screen.getByLabelText("Lab id"), { target: { value: "new-lab" } });
    fireEvent.change(screen.getByLabelText("Title"), { target: { value: "New lab" } });
    fireEvent.change(screen.getByLabelText("Summary"), { target: { value: "Summary text" } });
    fireEvent.click(screen.getByRole("button", { name: /Create authored lab/i }));
    await waitFor(() => expect(lab.authorCreate).toHaveBeenCalledWith("new-lab", "New lab", "Summary text"));
    fireEvent.click(screen.getByRole("button", { name: "README.md" }));
    fireEvent.change(screen.getByLabelText("Editing README.md"), { target: { value: "# Updated" } });
    fireEvent.click(screen.getByRole("button", { name: /Validate and save file/i }));
    expect(lab.authorSaveFile).toHaveBeenCalledWith("my-first-lab", "README.md", "# Updated");
    fireEvent.click(screen.getByRole("button", { name: /Export .crucible/i }));
    await waitFor(() =>
      expect(lab.exportPackage).toHaveBeenCalledWith("my-first-lab", "1.0.0", "Local Author", "GPL-3.0-or-later", true),
    );
    fireEvent.change(screen.getByLabelText(/Package path/i), { target: { value: "/tmp/import-one.crucible" } });
    fireEvent.click(screen.getByRole("button", { name: /Inspect package/i }));
    await waitFor(() => expect(lab.previewPackage).toHaveBeenCalledWith("/tmp/import-one.crucible"));
    expect(await screen.findByText(/Imported package/i)).toBeInTheDocument();
    fireEvent.click(screen.getByLabelText(/Trust this unsigned package once/i));
    fireEvent.click(screen.getByRole("button", { name: /Install selected labs/i }));
    await waitFor(() =>
      expect(lab.importPackage).toHaveBeenCalledWith("/tmp/import-one.crucible", ["import-one"], true, false),
    );
  });
});
