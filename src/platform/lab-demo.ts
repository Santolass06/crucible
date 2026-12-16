import type {
  LabCatalogView,
  LabDetailView,
  LabImagePlan,
  LabIsolationReport,
  LabOrphanReport,
  LabSessionView,
} from "./api";

const PYTHON_DIGEST = "sha256:cacea6413405af7efdaae645a67f890109dc8a3b5f138162491a2e56e87306a8";
const PYTHON_REF = `docker.io/library/python@${PYTHON_DIGEST}`;

const DEMO_LABS = [
  {
    id: "reflected-xss",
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
    summary: "A search page reflects the query into HTML without encoding; the patch escapes at the output boundary.",
    destructive: "none",
    crashExpected: false,
    warning: null,
    targetKind: "build",
    runtimeState: "ready",
    runtimeNote: "Rootless Podman 6.2.1 is available (demo).",
  },
  {
    id: "sql-injection",
    title: "SQL injection: query text is not data",
    conceptId: "web.sqli.query",
    track: "Web & API",
    tier: "T1",
    catalogTier: 1,
    difficulty: "beginner",
    effort: "S",
    timeMinutes: 35,
    recommended: true,
    prerequisites: [],
    cves: [],
    cvss: null,
    kev: false,
    category: "web",
    summary: "A user lookup concatenates the id parameter into SQL; parameter binding keeps it as data.",
    destructive: "none",
    crashExpected: false,
    warning: null,
    targetKind: "build",
    runtimeState: "ready",
    runtimeNote: "Rootless Podman 6.2.1 is available (demo).",
  },
  {
    id: "stack-overflow",
    title: "Stack overflow: bytes past the array bound",
    conceptId: "memory.stack.overflow",
    track: "Memory & Binary",
    tier: "T2",
    catalogTier: 1,
    difficulty: "intermediate",
    effort: "S",
    timeMinutes: 45,
    recommended: false,
    prerequisites: [],
    cves: [],
    cvss: null,
    kev: false,
    category: "memory",
    summary: "A C service copies a line into a fixed stack buffer; the overflow crosses into the adjacent role field.",
    destructive: "none",
    crashExpected: false,
    warning: null,
    targetKind: "build",
    runtimeState: "ready",
    runtimeNote: "Rootless Podman 6.2.1 is available (demo).",
  },
];

const demo: {
  sessions: LabSessionView[];
  sequence: number;
  approved: Set<string>;
  shellTranscript: string;
} = {
  sessions: [],
  sequence: 1,
  approved: new Set<string>(),
  shellTranscript: "",
};

function plan(labId: string, variant: string, local = true): LabImagePlan {
  const built = demo.sessions.some((session) => session.labId === labId && session.variant === variant);
  return {
    labId,
    variant,
    kind: "build",
    reference: `localhost/crucible-lab-${labId}-${variant}:local`,
    digest: null,
    local: built || local,
    approved: demo.approved.has(`${labId}:${variant}`),
    baseReference: PYTHON_REF,
    baseDigest: PYTHON_DIGEST,
    baseLocal: true,
    built,
    canPull: false,
    canStart: true,
    note: "Demo mode: local build plan is simulated.",
  };
}

export async function labCatalog(): Promise<LabCatalogView> {
  return {
    host: {
      arch: "amd64",
      cpus: 8,
      memoryMb: 16384,
      cpuBudget: 6,
      memoryBudgetMb: 12288,
      podmanVersion: "6.2.1",
      podmanAvailable: true,
    },
    labs: DEMO_LABS,
    paths: [
      {
        id: "web-fundamentals",
        name: "Web fundamentals",
        track: "Web & API",
        description: "Output encoding and query handling first, then current framework and engine bugs.",
        labs: ["reflected-xss", "sql-injection"],
      },
      {
        id: "memory-starter",
        name: "Memory starter",
        track: "Memory & Binary",
        description: "Stack layout, bounds checks and the consequence of writing past an array.",
        labs: ["stack-overflow"],
      },
    ],
  };
}

export async function labDetail(labId: string): Promise<LabDetailView> {
  const entry = DEMO_LABS.find((lab) => lab.id === labId);
  if (!entry) throw new Error(`unknown lab: ${labId}`);
  return {
    entry,
    manifest: {
      schema: "crucible.lab/v1",
      id: entry.id,
      title: entry.title,
      conceptId: entry.conceptId,
      track: entry.track,
      tier: entry.tier,
      catalogTier: entry.catalogTier,
      difficulty: entry.difficulty,
      effort: entry.effort,
      timeMinutes: entry.timeMinutes,
      recommended: entry.recommended,
      prerequisites: [],
      cves: [],
      cvss: null,
      kev: false,
      category: entry.category,
      summary: entry.summary,
      destructive: entry.destructive,
      crashExpected: false,
      warning: null,
      blastRadius: "Only the disposable target container on its internal lab network.",
      licensePolicy: "original",
      licenses: {
        target: "GPL-3.0-or-later (original Crucible code)",
        exploit: "GPL-3.0-or-later (original Crucible code)",
        redistributable: true,
        notes: "Demo content.",
      },
      tests: ["T1", "T2", "T3", "T4", "T5", "T7"],
      target: {
        type: "container",
        runtime: "podman",
        arch: ["amd64", "arm64"],
        kind: "build",
        image: null,
        patchedImage: null,
        patchedRecipe: null,
        baseImage: PYTHON_REF,
        containerfile: "target/Containerfile",
        buildArgs: { VARIANT: "vulnerable" },
        patchedBuildArgs: { VARIANT: "patched" },
        containerPort: 8080,
        health: { type: "http", path: "/", expectStatus: 200, timeoutSec: 60 },
        shell: ["/bin/sh"],
      },
      network: {
        internal: true,
        egress: "deny",
        publish: "loopback",
        dns: false,
        subnetPool: "10.42.0.0/16",
      },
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
        image: PYTHON_REF,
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
      vulnerable: { marker: "CRUCIBLE_DEMO_MARKER", maxAttempts: 2, timeoutSec: 60 },
      patched: { markerAbsent: true, targetHealthy: true },
      reset: { portsClosed: true, containersGone: true, networkGone: true, volumesGone: true },
      limits: { memoryMb: 192, pids: 128, hostLoadMax: 4.0 },
    },
    readme: `# ${entry.title}\n\nDemo briefing. Start the vulnerable target, run the exploit from the attacker container, then start the patched control and confirm the marker is absent.`,
    patch: "# Patch\n\nThe demo patch explains the boundary fix and why a blocklist is only a mitigation.",
    detect: "# Detection\n\nThe demo detection page lists a log signature, a network signature and a host artifact.",
    exploit: `import os\n\ndef assert_target_allowed():\n    return os.environ.get("CRUCIBLE_LAB_TOKEN")\n\nprint("demo exploit")`,
    containerfile: `FROM ${PYTHON_REF}\nARG VARIANT=vulnerable\nENV VARIANT=\${VARIANT}\nCMD ["python3", "/app/app.py"]`,
    images: {
      vulnerable: plan(entry.id, "vulnerable"),
      patched: plan(entry.id, "patched"),
      attacker: plan(entry.id, "attacker"),
    },
  };
}

export async function labImagePull(
  labId: string,
  variant: string,
  digest: string,
  confirmed: boolean,
): Promise<LabImagePlan> {
  if (!confirmed) throw new Error("image pull requires explicit confirmation after reviewing the pinned digest");
  demo.approved.add(`${labId}:${variant}`);
  return { ...plan(labId, variant), approved: true, local: true, note: `Demo: ${digest.slice(0, 19)}… approved.` };
}

export async function labStart(
  labId: string,
  projectId?: string,
  variant = "vulnerable",
): Promise<LabSessionView> {
  if (!DEMO_LABS.some((lab) => lab.id === labId)) throw new Error(`unknown lab: ${labId}`);
  const now = Date.now();
  const port = 49152 + (demo.sequence % 1000);
  const session: LabSessionView = {
    id: `lab-demo-${demo.sequence++}`,
    projectId: projectId ?? "scratch",
    labId,
    variant,
    runId: `lab-run-demo-${demo.sequence}`,
    status: "running",
    result: "none",
    networkName: `crucible-lab-${labId}-demo`,
    containerName: `crucible-lab-${labId}-demo-target`,
    nftTable: "crucible_demo",
    imageRef: `localhost/crucible-lab-${labId}-${variant}:local`,
    subnet: "10.42.100.0/24",
    targetIp: "10.42.100.1",
    targetHost: "127.0.0.1",
    targetPort: port,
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
    createdAt: now,
    updatedAt: now,
    resetAt: null,
    replayedFrom: null,
  };
  demo.sessions = [session, ...demo.sessions];
  return session;
}

export async function labSessions(projectId?: string, limit = 50): Promise<LabSessionView[]> {
  return demo.sessions.filter((session) => !projectId || session.projectId === projectId).slice(0, limit);
}

function updateDemo(sessionId: string, change: (session: LabSessionView) => LabSessionView): LabSessionView {
  const existing = demo.sessions.find((session) => session.id === sessionId);
  if (!existing) throw new Error(`unknown lab session: ${sessionId}`);
  const updated = change({ ...existing, progress: { ...existing.progress } });
  demo.sessions = demo.sessions.map((session) => (session.id === sessionId ? updated : session));
  return updated;
}

export async function labStop(sessionId: string): Promise<LabSessionView> {
  return updateDemo(sessionId, (session) => ({ ...session, status: "stopped", updatedAt: Date.now() }));
}

export async function labRestart(sessionId: string): Promise<LabSessionView> {
  return updateDemo(sessionId, (session) => ({ ...session, status: "running", updatedAt: Date.now() }));
}

export async function labReset(sessionId: string): Promise<LabSessionView> {
  return updateDemo(sessionId, (session) => ({
    ...session,
    status: "reset",
    resetAt: Date.now(),
    updatedAt: Date.now(),
    progress: { ...session.progress, reset: true },
  }));
}

export async function labReplay(sessionId: string): Promise<LabSessionView> {
  const previous = demo.sessions.find((session) => session.id === sessionId);
  if (!previous) throw new Error(`unknown lab session: ${sessionId}`);
  updateDemo(sessionId, (session) => ({ ...session, status: "replayed", updatedAt: Date.now() }));
  const next = await labStart(previous.labId, previous.projectId, previous.variant);
  return updateDemo(next.id, (session) => ({ ...session, replayedFrom: previous.id }));
}

export async function labRunExploit(sessionId: string): Promise<LabSessionView> {
  return updateDemo(sessionId, (session) => {
    const exploited = session.variant === "vulnerable";
    return {
      ...session,
      result: exploited ? "exploited" : "patched_held",
      resultDetail: exploited
        ? "vulnerable target produced the expected marker after 1 attempt(s)"
        : "patched control stayed healthy and the marker was absent after 1 attempt(s)",
      transcript: `${session.transcript}\n[lab exploit lab=${session.labId} variant=${session.variant} result=${exploited ? "exploited" : "patched_held"}]\n${exploited ? "CRUCIBLE_DEMO_MARKER" : "escaped or blocked"}`.trim(),
      progress: {
        ...session.progress,
        exploitRun: exploited ? true : session.progress.exploitRun,
        patchedControl: exploited ? session.progress.patchedControl : true,
      },
      updatedAt: Date.now(),
    };
  });
}

export async function labProbeIsolation(sessionId: string): Promise<LabIsolationReport> {
  updateDemo(sessionId, (session) => ({
    ...session,
    progress: { ...session.progress, isolationChecked: true },
    updatedAt: Date.now(),
  }));
  return {
    sessionId,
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
    detail: "exit=Some(0) timeout=false stdout=gateway=blocked public=blocked metadata=blocked dns=blocked caps=dropped",
  };
}

export async function labCleanup(): Promise<LabOrphanReport> {
  return {
    containersRemoved: 0,
    networksRemoved: 0,
    volumesRemoved: 0,
    sessionsMarked: 0,
    detail: "Demo cleanup: nothing to remove.",
  };
}

export async function labSaveTranscript(sessionId: string, transcript: string): Promise<LabSessionView> {
  return updateDemo(sessionId, (session) => ({
    ...session,
    transcript: session.transcript ? `${session.transcript}\n${transcript}` : transcript,
    updatedAt: Date.now(),
  }));
}

export async function labMarkProgress(sessionId: string, step: string): Promise<LabSessionView> {
  return updateDemo(sessionId, (session) => ({
    ...session,
    progress: { ...session.progress, briefing: Boolean(step) || session.progress.briefing },
    updatedAt: Date.now(),
  }));
}
