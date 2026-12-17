import type {
  LabCatalogView,
  LabDetailView,
  LabImagePlan,
  LabIsolationReport,
  LabOrphanReport,
  LabPackageExportResult,
  LabPackageInstallResult,
  LabPackagePreview,
  LabPackageRecord,
  LabSessionView,
  LabSigningIdentity,
  LabTrustedKeyRecord,
} from "./api";

const PYTHON_DIGEST = "sha256:cacea6413405af7efdaae645a67f890109dc8a3b5f138162491a2e56e87306a8";
const PYTHON_REF = `docker.io/library/python@${PYTHON_DIGEST}`;

const DEMO_LABS = [
  {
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
    source: "embedded",
    version: null,
    userSuppliedMedia: false,
    licenseNotice: null,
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
    source: "embedded",
    version: null,
    userSuppliedMedia: false,
    licenseNotice: null,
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
  packages: LabPackageRecord[];
  trustedKeys: LabTrustedKeyRecord[];
  mediaAcks: Set<string>;
  draftFiles: Record<string, { name: string; content: string }[]>;
} = {
  sessions: [],
  sequence: 1,
  approved: new Set<string>(),
  shellTranscript: "",
  packages: [],
  trustedKeys: [],
  mediaAcks: new Set<string>(),
  draftFiles: {},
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
        baseImage: PYTHON_REF,
        patchedBaseImage: null,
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

export async function labAcknowledgeMedia(labId: string): Promise<LabDetailView> {
  const detail = await labDetail(labId);
  if (!detail.userSuppliedMedia) throw new Error("this lab does not require media acknowledgement");
  demo.mediaAcks.add(labId);
  return { ...detail, licenseAcknowledged: true };
}

export async function labPackages(): Promise<LabPackageRecord[]> {
  return demo.packages.map((record) => ({ ...record }));
}

export async function labTrustedKeys(): Promise<LabTrustedKeyRecord[]> {
  return demo.trustedKeys.map((record) => ({ ...record }));
}

export async function labSigningIdentity(): Promise<LabSigningIdentity> {
  return { publicKey: "ab".repeat(32), fingerprint: "0123456789abcdef" };
}

export async function labAuthorCreate(id: string, title: string, summary: string): Promise<LabPackageRecord> {
  if (!/^[a-z0-9][a-z0-9-]{1,39}$/.test(id)) throw new Error("lab id must be a lowercase slug");
  if (DEMO_LABS.some((lab) => lab.id === id) || demo.packages.some((record) => record.labId === id)) {
    throw new Error(`lab id is already used: ${id}`);
  }
  const files = [
    {
      name: "lab.json",
      content: JSON.stringify({ schema: "crucible.lab/v1", id, title, summary }, null, 2),
    },
    { name: "README.md", content: `# ${title}\n\n${summary}\n` },
  ];
  demo.draftFiles[id] = files;
  const record: LabPackageRecord = {
    labId: id,
    version: "0.1.0",
    title,
    author: "local author",
    license: "GPL-3.0-or-later",
    packageSha256: "00".repeat(32),
    signerPublicKey: null,
    signatureStatus: "unsigned",
    source: "authored",
    installedAt: Date.now(),
  };
  demo.packages = [record, ...demo.packages];
  return { ...record };
}

export async function labAuthorSaveFile(labId: string, relativePath: string, content: string): Promise<void> {
  if (!demo.packages.some((record) => record.labId === labId && record.source === "authored")) {
    throw new Error(`lab ${labId} is not an authored package`);
  }
  const files = demo.draftFiles[labId] ?? [];
  const existing = files.find((file) => file.name === relativePath);
  if (existing) existing.content = content;
  else files.push({ name: relativePath, content });
  demo.draftFiles[labId] = files;
}

export async function labExportPackage(
  labId: string,
  version: string,
  author: string,
  license: string,
  signed: boolean,
): Promise<LabPackageExportResult> {
  if (!/^\d+(\.\d+){0,2}$/.test(version)) throw new Error("lab package version must be numeric dot form");
  if (!author.trim()) throw new Error("package author is required");
  if (!license.trim()) throw new Error("package license is required");
  const entry = DEMO_LABS.find((lab) => lab.id === labId);
  const packageRecord = demo.packages.find((record) => record.labId === labId);
  const title = entry?.title ?? packageRecord?.title ?? labId;
  const path = `/tmp/crucible-demo/${labId}-${version}.crucible`;
  const manifest = {
    schema: "crucible.lab-package/v1",
    version,
    title,
    author,
    license,
    minAppVersion: "0.1.0",
    runtime: "podman",
    labs: [{ id: labId, version, title }],
    signerPublicKey: signed ? "ab".repeat(32) : null,
  };
  return {
    path,
    sha256: "11".repeat(32),
    sizeBytes: 2048,
    signed,
    signerPublicKey: signed ? "ab".repeat(32) : null,
    signerFingerprint: signed ? "0123456789abcdef" : null,
    manifest,
  };
}

export async function labPackagePreview(path: string): Promise<LabPackagePreview> {
  if (!path.endsWith(".crucible")) throw new Error("package path must point to a .crucible file");
  return {
    path,
    sha256: "22".repeat(32),
    sizeBytes: 2048,
    manifest: {
      schema: "crucible.lab-package/v1",
      version: "1.0.0",
      title: "Demo package",
      author: "Demo author",
      license: "GPL-3.0-or-later",
      minAppVersion: "0.1.0",
      runtime: "podman",
      labs: [{ id: "demo-package-lab", version: "1.0.0", title: "Demo package lab" }],
      signerPublicKey: null,
    },
    labs: [
      {
        id: "demo-package-lab",
        version: "1.0.0",
        title: "Demo package lab",
        conceptId: "web.authoring.demo-package-lab",
        track: "Web & API",
        tier: "T1",
        destructive: "none",
        userSuppliedMedia: false,
      },
    ],
    files: ["manifest.json", "checksums.sha256", "labs/demo-package-lab/lab.json"],
    signatureStatus: "unsigned",
    signerPublicKey: null,
    signerFingerprint: null,
    keyPinned: false,
  };
}

export async function labPackageImport(
  path: string,
  selectedLabs: string[],
  trustUnsigned: boolean,
  pinSigner: boolean,
): Promise<LabPackageInstallResult> {
  const preview = await labPackagePreview(path);
  if (preview.signatureStatus === "unsigned" && !trustUnsigned) {
    throw new Error("unsigned lab packages are disabled; enable the global policy or trust this package once");
  }
  if (preview.signatureStatus === "signed" && !preview.keyPinned && !pinSigner) {
    throw new Error("signer key is not pinned; review the fingerprint and pin it explicitly to import");
  }
  if (selectedLabs.length === 0) throw new Error("select at least one lab from the package");
  const installed = selectedLabs.map((id) => {
    const record: LabPackageRecord = {
      labId: id,
      version: preview.manifest.version,
      title: preview.labs.find((lab) => lab.id === id)?.title ?? id,
      author: preview.manifest.author,
      license: preview.manifest.license,
      packageSha256: preview.sha256,
      signerPublicKey: preview.signerPublicKey,
      signatureStatus: preview.signatureStatus,
      source: "imported",
      installedAt: Date.now(),
    };
    demo.packages = [record, ...demo.packages];
    return record;
  });
  return {
    installed,
    signatureStatus: preview.signatureStatus,
    message: `installed ${installed.length} lab package(s); nothing is started automatically`,
  };
}

export async function labPackageRemove(labId: string, version: string): Promise<void> {
  demo.packages = demo.packages.filter((record) => !(record.labId === labId && record.version === version));
  delete demo.draftFiles[labId];
}
