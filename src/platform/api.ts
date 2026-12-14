import { invoke, isTauri } from "@tauri-apps/api/core";
import { canRun, type SafetyMode } from "../features/safety/model";
import { validateTarget } from "../features/cve/model";

export type AppInfo = {
  name: string;
  version: string;
  license: string;
  arch: string;
  os: string;
  terms_version: string;
};

export type Settings = {
  safety_mode: SafetyMode;
  terms_accepted_version: string | null;
  theme: "dark" | "light";
  active_project_id: string | null;
};

export type ToolReport = {
  id: string;
  binary: string;
  installed: boolean;
  version: string | null;
  required: boolean;
};

export type Adapter = {
  name: string;
  driver: string;
  bus: "usb" | "pci" | "other";
  mac: string;
  modes: string[];
  internal: boolean;
};

export type DoctorReport = {
  tools: ToolReport[];
  adapters: Adapter[];
  helper: boolean;
  disk_free_gb: number;
  stale_netns: boolean;
  notes: string[];
};

export type Project = {
  id: string;
  name: string;
  scope: string;
  createdAt: number;
  updatedAt: number;
};

export type JobStatus = "running" | "exited" | "cancelled" | "failed";

export type JobRecord = {
  id: string;
  projectId: string;
  tool: string;
  args: string[];
  cwd: string | null;
  status: JobStatus;
  exitCode: number | null;
  startedAt: number;
  finishedAt: number | null;
  outputPath: string | null;
};

export type JobSpec = {
  tool: string;
  args: string[];
  cwd?: string | null;
  timeout_ms?: number;
};

export type SearchHit = {
  kind: "project" | "tool" | "job" | "audit" | "device" | "finding";
  id: string;
  title: string;
  snippet: string;
  projectId: string | null;
  auditId: string | null;
};

export type NmapProfile = {
  id: string;
  name: string;
  description: string;
  rootRequired: boolean;
  args: string[];
};

export type NmapPlan = {
  profileId: string;
  args: string[];
  outputPath: string;
  rootRequired: boolean;
  warning: string | null;
};

export type TerminalEvent = {
  sessionId: string;
  kind: "data" | "exit" | "error";
  data?: string;
  code?: number;
  message?: string;
};

const DEMO_TERMS_VERSION = "2026-12-14";

const DEMO_TOOLS: ToolReport[] = [
  { id: "nmap", binary: "/usr/bin/nmap", installed: true, version: "7.95", required: true },
  { id: "aircrack-ng", binary: "/usr/bin/aircrack-ng", installed: true, version: "1.7", required: true },
  { id: "iw", binary: "/usr/bin/iw", installed: true, version: "6.9", required: true },
  { id: "bettercap", binary: "/usr/bin/bettercap", installed: true, version: "2.32.0", required: false },
  { id: "hydra", binary: "/usr/bin/hydra", installed: false, version: null, required: false },
  { id: "hashcat", binary: "/usr/bin/hashcat", installed: false, version: null, required: false },
  { id: "msfconsole", binary: "/opt/metasploit/msfconsole", installed: false, version: null, required: false },
  { id: "searchsploit", binary: "/usr/bin/searchsploit", installed: false, version: null, required: false },
  { id: "reaver", binary: "/usr/bin/reaver", installed: false, version: null, required: false },
  { id: "macchanger", binary: "/usr/bin/macchanger", installed: false, version: null, required: false },
  { id: "nuclei", binary: "/usr/local/bin/nuclei", installed: false, version: null, required: false },
  { id: "cameradar", binary: "/usr/local/bin/cameradar", installed: false, version: null, required: false },
];

const DEMO_ADAPTERS: Adapter[] = [
  {
    name: "wlx-crucible0",
    driver: "mt76x2u",
    bus: "usb",
    mac: "02:00:00:00:00:01",
    modes: ["managed", "monitor", "AP", "IBSS", "mesh", "P2P"],
    internal: false,
  },
  {
    name: "wlo1",
    driver: "rtw89",
    bus: "pci",
    mac: "02:00:00:00:00:02",
    modes: ["managed", "monitor", "AP"],
    internal: true,
  },
];

const DEMO_PROJECTS: Project[] = [
  { id: "scratch", name: "Scratch", scope: "", createdAt: 0, updatedAt: 0 },
];

const DEMO_NMAP_PROFILES: NmapProfile[] = [
  {
    id: "discovery",
    name: "Discovery",
    description: "Host discovery without a port scan.",
    rootRequired: false,
    args: ["-sn"],
  },
  {
    id: "quick",
    name: "Quick ports",
    description: "Top ports with a fast timing template.",
    rootRequired: false,
    args: ["-T4", "-F"],
  },
  {
    id: "service",
    name: "Service versions",
    description: "TCP connect scan with light version detection.",
    rootRequired: false,
    args: ["-sT", "-sV", "--version-light"],
  },
];

const demoState: { settings: Settings; projects: Project[]; jobs: JobRecord[] } = {
  settings: {
    safety_mode: "safe",
    terms_accepted_version: null,
    theme: "dark",
    active_project_id: null,
  },
  projects: DEMO_PROJECTS.map((project) => ({ ...project })),
  jobs: [],
};

function cloneTools(tools: ToolReport[]): ToolReport[] {
  return tools.map((tool) => ({ ...tool }));
}

function cloneAdapters(adapters: Adapter[]): Adapter[] {
  return adapters.map((adapter) => ({ ...adapter, modes: [...adapter.modes] }));
}

export async function appInfo(): Promise<AppInfo> {
  if (!isTauri()) {
    return {
      name: "Crucible",
      version: "0.1.0",
      license: "GPL-3.0",
      arch: "x86_64",
      os: "linux",
      terms_version: DEMO_TERMS_VERSION,
    };
  }
  return invoke<AppInfo>("app_info");
}

export async function getSettings(): Promise<Settings> {
  if (!isTauri()) return { ...demoState.settings };
  return invoke<Settings>("get_settings");
}

export async function setSafetyMode(mode: SafetyMode): Promise<void> {
  if (!isTauri()) {
    demoState.settings.safety_mode = mode;
    return;
  }
  await invoke("set_safety_mode", { mode });
}

export async function acceptTerms(version: string): Promise<void> {
  if (!isTauri()) {
    demoState.settings.terms_accepted_version = version;
    return;
  }
  await invoke("accept_terms", { version });
}

export async function doctor(): Promise<DoctorReport> {
  if (!isTauri()) {
    return {
      tools: cloneTools(DEMO_TOOLS),
      adapters: cloneAdapters(DEMO_ADAPTERS),
      helper: true,
      disk_free_gb: 42.6,
      stale_netns: false,
      notes: [
        "Demo backend: no Tauri runtime detected.",
        "Required binaries are checked before any run.",
        "Adapter inventory is read-only.",
      ],
    };
  }
  return invoke<DoctorReport>("doctor");
}

export async function listProjects(): Promise<Project[]> {
  if (!isTauri()) return demoState.projects.map((project) => ({ ...project }));
  return invoke<Project[]>("list_projects");
}

export async function createProject(name: string, scope: string): Promise<Project> {
  if (!isTauri()) {
    const now = Date.now();
    const project: Project = {
      id: `project-${now.toString(36)}`,
      name,
      scope,
      createdAt: now,
      updatedAt: now,
    };
    demoState.projects.push(project);
    return project;
  }
  return invoke<Project>("create_project", { name, scope });
}

export async function setActiveProject(projectId: string): Promise<Settings> {
  if (!isTauri()) {
    demoState.settings.active_project_id = projectId;
    return { ...demoState.settings };
  }
  return invoke<Settings>("set_active_project", { projectId });
}

export async function runJob(spec: JobSpec, projectId?: string): Promise<string> {
  if (!isTauri()) {
    const now = Date.now();
    const id = `demo-job-${demoState.jobs.length + 1}`;
    demoState.jobs.unshift({
      id,
      projectId: projectId ?? demoState.settings.active_project_id ?? "scratch",
      tool: spec.tool,
      args: [...spec.args],
      cwd: spec.cwd ?? null,
      status: "exited",
      exitCode: 0,
      startedAt: now,
      finishedAt: now,
      outputPath: null,
    });
    return id;
  }
  return invoke<string>("run_job", { spec, projectId });
}

export async function cancelJob(jobId: string): Promise<void> {
  if (!isTauri()) {
    const job = demoState.jobs.find((candidate) => candidate.id === jobId);
    if (job) {
      job.status = "cancelled";
      job.finishedAt = Date.now();
    }
    return;
  }
  await invoke("cancel_job", { jobId });
}

export async function listJobs(projectId?: string, limit = 20): Promise<JobRecord[]> {
  if (!isTauri()) {
    return demoState.jobs
      .filter((job) => !projectId || job.projectId === projectId)
      .slice(0, limit)
      .map((job) => ({ ...job, args: [...job.args] }));
  }
  return invoke<JobRecord[]>("list_jobs", { projectId, limit });
}

export async function jobOutput(jobId: string, tail?: number): Promise<string> {
  if (!isTauri()) return "";
  return invoke<string>("job_output", { jobId, tail });
}

export async function jobStdout(jobId: string, limit?: number): Promise<string> {
  if (!isTauri()) return "";
  return invoke<string>("job_stdout", { jobId, limit });
}

export async function exportJob(jobId: string, format: "xml" | "text"): Promise<string> {
  if (!isTauri()) {
    const job = demoState.jobs.find((candidate) => candidate.id === jobId);
    return job?.outputPath ?? `/tmp/crucible-demo-${jobId}.${format}`;
  }
  return invoke<string>("export_job", { jobId, format });
}

export async function search(query: string, projectId?: string, limit = 20): Promise<SearchHit[]> {
  const needle = query.trim().toLowerCase();
  if (!needle) return [];
  if (!isTauri()) {
    const hits: SearchHit[] = [];
    for (const project of demoState.projects) {
      if (`${project.name} ${project.scope}`.toLowerCase().includes(needle)) {
        hits.push({
          kind: "project",
          id: project.id,
          title: project.name,
          snippet: project.scope,
          projectId: project.id,
          auditId: null,
        });
      }
    }
    for (const tool of DEMO_TOOLS) {
      if (`${tool.id} ${tool.binary} ${tool.version ?? ""}`.toLowerCase().includes(needle)) {
        hits.push({
          kind: "tool",
          id: tool.id,
          title: tool.id,
          snippet: `${tool.binary} ${tool.version ?? ""}`.trim(),
          projectId: null,
          auditId: null,
        });
      }
    }
    for (const job of demoState.jobs) {
      if (`${job.tool} ${job.args.join(" ")}`.toLowerCase().includes(needle)) {
        hits.push({
          kind: "job",
          id: job.id,
          title: `${job.tool} ${job.args.join(" ")}`,
          snippet: job.status,
          projectId: job.projectId,
          auditId: null,
        });
      }
    }
    return hits.slice(0, limit);
  }
  return invoke<SearchHit[]>("search", { query, projectId, limit });
}

export async function searchReindex(): Promise<number> {
  if (!isTauri()) return DEMO_TOOLS.length + demoState.projects.length + demoState.jobs.length;
  return invoke<number>("search_reindex");
}

export async function nmapProfiles(): Promise<NmapProfile[]> {
  if (!isTauri()) return DEMO_NMAP_PROFILES.map((profile) => ({ ...profile, args: [...profile.args] }));
  return invoke<NmapProfile[]>("nmap_profiles");
}

export async function nmapPlan(profileId: string, target: string, extraArgs: string[]): Promise<NmapPlan> {
  if (!isTauri()) {
    const profile = DEMO_NMAP_PROFILES.find((candidate) => candidate.id === profileId);
    if (!profile) throw new Error(`unknown Nmap profile: ${profileId}`);
    if (!target || target.startsWith("-") || /\s/.test(target)) {
      throw new Error("target must be one host, address or CIDR without spaces");
    }
    const outputPath = `/tmp/crucible-demo-nmap-${Date.now()}.xml`;
    return {
      profileId,
      args: [...profile.args, ...extraArgs, target, "-oX", outputPath],
      outputPath,
      rootRequired: profile.rootRequired,
      warning: extraArgs.some((argument) => argument.startsWith("--script")) ? "Nmap scripts execute code." : null,
    };
  }
  return invoke<NmapPlan>("nmap_plan", { profileId, target, extraArgs });
}

export type LanHost = {
  ip: string;
  mac: string | null;
  hostname: string | null;
  vendor: string | null;
  sources: string[];
};

export type LanReport = {
  subnet: string;
  hosts: LanHost[];
  notes: string[];
};

export type NucleiFinding = {
  templateId: string;
  name: string;
  severity: "info" | "low" | "medium" | "high" | "critical" | "unknown";
  host: string;
  matchedAt: string;
  description: string;
  references: string[];
  timestamp: string;
};

export type NucleiPlan = {
  target: string;
  args: string[];
};

export type ExploitSearchHit = {
  id: string;
  title: string;
  path: string;
  kind: string;
  platform: string;
  date: string;
  cve: string[];
};

export type ArsenalEntry = {
  id: string;
  title: string;
  path: string;
  source: string;
  cve: string[];
  importedAt: number;
  notes: string;
};

export async function lanDiscover(subnet: string): Promise<LanReport> {
  if (!isTauri()) {
    return {
      subnet,
      hosts: [
        { ip: "192.168.1.1", mac: "02:00:00:00:00:01", hostname: "router.lan", vendor: "Demo", sources: ["nmap", "arp"] },
        { ip: "192.168.1.42", mac: null, hostname: "camera.lan", vendor: null, sources: ["nmap"] },
      ],
      notes: ["Demo backend: no live discovery was performed."],
    };
  }
  return invoke<LanReport>("lan_discover", { subnet });
}

export async function nucleiPlan(target: string, severities: string[]): Promise<NucleiPlan> {
  if (!isTauri()) {
    return {
      target,
      args: ["-jsonl", "-silent", "-severity", severities.join(","), "-u", target],
    };
  }
  return invoke<NucleiPlan>("nuclei_plan", { target, severities });
}

export async function nucleiParseJsonl(text: string): Promise<NucleiFinding[]> {
  if (!isTauri()) return [];
  return invoke<NucleiFinding[]>("nuclei_parse_jsonl", { text });
}

export async function arsenalSearch(query: string): Promise<ExploitSearchHit[]> {
  if (!isTauri()) {
    return [
      {
        id: "demo-1",
        title: "Demo camera auth bypass",
        path: "exploits/hardware/webapps/demo-camera.txt",
        kind: "webapps",
        platform: "hardware",
        date: "2020-01-01",
        cve: ["CVE-0000-0000"],
      },
    ].filter((hit) => hit.title.toLowerCase().includes(query.toLowerCase()));
  }
  return invoke<ExploitSearchHit[]>("arsenal_search", { query });
}

export async function arsenalList(): Promise<ArsenalEntry[]> {
  if (!isTauri()) return [];
  return invoke<ArsenalEntry[]>("arsenal_list");
}

export async function arsenalImport(hit: ExploitSearchHit): Promise<ArsenalEntry> {
  if (!isTauri()) {
    return {
      id: hit.id,
      title: hit.title,
      path: hit.path,
      source: "searchsploit",
      cve: [...hit.cve],
      importedAt: Date.now(),
      notes: "",
    };
  }
  return invoke<ArsenalEntry>("arsenal_import", { hit });
}

export type CveSeverity = "critical" | "high" | "medium" | "low" | "info";
export type CveModule = "lan" | "smb" | "rdp" | "wifi" | "ble" | "camera" | "web" | "msf";
export type CveDeviceClass =
  | "router"
  | "camera"
  | "ble-audio"
  | "ble-lock"
  | "ci"
  | "web"
  | "smb"
  | "rdp"
  | "nas"
  | "wifi";
export type CveWave =
  | "widely-used"
  | "widely-used-catalog"
  | "current-kev"
  | "recent-candidates"
  | "legacy-kev"
  | "legacy-lab";
export type CveInstalledBase = "very-high" | "high" | "medium-high" | "medium" | "low" | "niche";
export type CveStillSupported = "true" | "false" | "partial";
export type CveEvidenceKind =
  | "behavioral"
  | "behavioral-caveat"
  | "fingerprint"
  | "version-only"
  | "destructive-only";

export type CveRequest = {
  method: "GET";
  path: string;
  headers: { name: string; value: string }[];
};

export type CveMatcher = {
  status: number[];
  contentTypeAny: string[];
  headersAny: string[];
  bodyAll: string[];
  bodyAny: string[];
  bodyNone: string[];
};

export type CveProbe = {
  baseline: CveRequest;
  baselineExpect: CveMatcher;
  request: CveRequest;
  expect: CveMatcher;
  negative: CveMatcher;
};

export type CveVariant = {
  id: string;
  title: string;
  mode: SafetyMode;
  kind: "http-baseline-diff";
  timeoutMs: number;
  maxRequests: number;
  warning: string | null;
  description: string;
  notSent: string[];
  probe: CveProbe;
};

export type CveEntry = {
  id: string;
  title: string;
  severity: CveSeverity;
  cvss: { version: string; score: number; vector: string; source: string };
  kev: boolean;
  kevAdded: string | null;
  published: string;
  module: CveModule;
  deviceClass: CveDeviceClass;
  affected: { vendor: string; product: string; versions: string; fixed: string | null };
  market: {
    wave: CveWave;
    installedBase: CveInstalledBase;
    stillSupported: CveStillSupported;
    prevalence: string;
    prevalenceScore: number;
    qualityScore: number;
    rankScore: number;
  };
  evidence: CveEvidenceKind;
  remediation: string;
  falsePositive: string;
  patchedControl: string;
  references: { type: string; url: string }[];
  variants: CveVariant[];
  fixtures: { vulnerable: string; patched: string; ambiguous: string };
};

export type CvePackView = {
  schema: string;
  packVersion: string;
  publishedAt: string;
  sourcesFetchedAt: string;
  license: string;
  entriesSha256: string;
  mode: SafetyMode;
  entries: CveEntry[];
};

export type CveRunStatus = "vulnerable" | "safe" | "unknown" | "error" | "skipped";
export type CveConfidence = "confirmed" | "likely" | "unknown";

export type CveEvidence = {
  baselineStatus: number | null;
  probeStatus: number | null;
  contentType: string | null;
  bodySha256: string | null;
  bodyBytes: number | null;
  matched: string[];
  failed: string[];
  requestsSent: number;
  durationMs: number;
};

export type CveRunRecord = {
  id: string;
  entryId: string;
  variantId: string;
  target: string;
  mode: SafetyMode;
  variantMode: SafetyMode;
  status: CveRunStatus;
  confidence: CveConfidence;
  reason: string;
  evidence: CveEvidence;
  startedAt: number;
  finishedAt: number;
  projectId: string;
};

const DEMO_CVE_MATCHER: CveMatcher = {
  status: [200],
  contentTypeAny: ["xml"],
  headersAny: [],
  bodyAll: ["<deviceinfo>", "<firmwareversion>"],
  bodyAny: [],
  bodyNone: [],
};

const DEMO_CVE_ENTRY: CveEntry = {
  id: "CVE-2017-7921",
  title: "Hikvision camera and NVR authentication bypass",
  severity: "critical",
  cvss: {
    version: "3.1",
    score: 9.8,
    vector: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
    source: "NVD",
  },
  kev: true,
  kevAdded: "2026-03-05",
  published: "2017-05-06",
  module: "camera",
  deviceClass: "camera",
  affected: {
    vendor: "Hikvision",
    product: "DS-2CD and DS-2DF camera/NVR firmware",
    versions: "Multiple firmware families before the vendor fix",
    fixed: "Vendor firmware released after ICSA-17-124-01",
  },
  market: {
    wave: "widely-used",
    installedBase: "very-high",
    stillSupported: "false",
    prevalence: "Ubiquitous cameras and OEM rebrands; KEV renewed in 2026.",
    prevalenceScore: 5,
    qualityScore: 3,
    rankScore: 13,
  },
  evidence: "behavioral",
  remediation: "Update the device firmware and restrict management access to the local network.",
  falsePositive:
    "The baseline must return 401 or 403 with an App-webs or Digest signal. A catch-all page or timeout is unknown.",
  patchedControl: "The patched fixture keeps the baseline denial and returns 401 for the auth parameter.",
  references: [{ type: "nvd", url: "https://nvd.nist.gov/vuln/detail/CVE-2017-7921" }],
  variants: [
    {
      id: "device-info-read",
      title: "Read device information through the legacy auth parameter",
      mode: "safe",
      kind: "http-baseline-diff",
      timeoutMs: 5000,
      maxRequests: 2,
      warning: null,
      description: "One baseline and one authenticated probe; the body is hashed and discarded.",
      notSent: ["No POST, login, configuration change or firmware request"],
      probe: {
        baseline: { method: "GET", path: "/system/deviceInfo", headers: [] },
        baselineExpect: {
          status: [401, 403],
          contentTypeAny: [],
          headersAny: ["app-webs", "www-authenticate: digest"],
          bodyAll: [],
          bodyAny: [],
          bodyNone: [],
        },
        request: {
          method: "GET",
          path: "/system/deviceInfo?auth=YWRtaW46MTEK",
          headers: [{ name: "Accept", value: "application/xml" }],
        },
        expect: DEMO_CVE_MATCHER,
        negative: {
          status: [401, 403],
          contentTypeAny: [],
          headersAny: [],
          bodyAll: [],
          bodyAny: [],
          bodyNone: [],
        },
      },
    },
  ],
  fixtures: {
    vulnerable: "fixtures/CVE-2017-7921/vulnerable.json",
    patched: "fixtures/CVE-2017-7921/patched.json",
    ambiguous: "fixtures/CVE-2017-7921/ambiguous.json",
  },
};

const DEMO_CVE_PACK: CvePackView = {
  schema: "crucible.cve-pack/v1",
  packVersion: "2026.12.1",
  publishedAt: "2026-12-14",
  sourcesFetchedAt: "2026-12-14",
  license: "GPL-3.0-or-later",
  entriesSha256: "demo",
  mode: "safe",
  entries: [DEMO_CVE_ENTRY],
};

const demoCveRuns: CveRunRecord[] = [];

export async function cvePack(): Promise<CvePackView> {
  if (!isTauri()) {
    const mode = demoState.settings.safety_mode;
    return {
      ...DEMO_CVE_PACK,
      mode,
      entries: DEMO_CVE_PACK.entries
        .map((entry) => ({
          ...entry,
          variants: entry.variants.filter((variant) => canRun(variant.mode, mode)),
        }))
        .filter((entry) => entry.variants.length > 0),
    };
  }
  return invoke<CvePackView>("cve_pack");
}

export async function cveRun(
  entryId: string,
  variantId: string,
  target: string,
): Promise<CveRunRecord> {
  if (!isTauri()) {
    const targetError = validateTarget(target);
    if (targetError) throw new Error(targetError);
    const pack = await cvePack();
    const entry = pack.entries.find((candidate) => candidate.id === entryId);
    const variant = entry?.variants.find((candidate) => candidate.id === variantId);
    if (!entry || !variant) {
      throw new Error("the variant is not visible in the current Safety Mode");
    }
    const now = Date.now();
    const run: CveRunRecord = {
      id: `demo-cve-${now.toString(36)}`,
      entryId,
      variantId,
      target,
      mode: pack.mode,
      variantMode: variant.mode,
      status: "unknown",
      confidence: "unknown",
      reason: "demo_mode",
      evidence: {
        baselineStatus: null,
        probeStatus: null,
        contentType: null,
        bodySha256: null,
        bodyBytes: null,
        matched: [],
        failed: [],
        requestsSent: 0,
        durationMs: 0,
      },
      startedAt: now,
      finishedAt: now,
      projectId: demoState.settings.active_project_id ?? "scratch",
    };
    demoCveRuns.unshift(run);
    return { ...run, evidence: { ...run.evidence } };
  }
  return invoke<CveRunRecord>("cve_run", { entryId, variantId, target });
}

export async function cveRuns(limit = 50): Promise<CveRunRecord[]> {
  if (!isTauri()) {
    return demoCveRuns
      .slice(0, limit)
      .map((run) => ({ ...run, evidence: { ...run.evidence } }));
  }
  return invoke<CveRunRecord[]>("cve_runs", { limit });
}

export type AuditLevel = "safe" | "intrusive" | "destructive";
export type AuditStatus =
  | "review"
  | "running"
  | "completed"
  | "aborted-link-lost"
  | "aborted-scope"
  | "failed";

export type AuditCandidate = {
  interface: string;
  address: string;
  subnet: string;
  gateway: string | null;
  isDefault: boolean;
  valid: boolean;
  reason: string | null;
};

export type AuditScopeView = {
  candidates: AuditCandidate[];
  notes: string[];
};

export type AuditDevice = {
  id: string;
  auditId: string;
  ip: string;
  mac: string | null;
  randomizedMac: boolean;
  oui: string | null;
  hostname: string | null;
  deviceClass: string;
  vendor: string | null;
  model: string | null;
  firmware: string | null;
  identityConfidence: CveConfidence;
  isGateway: boolean;
  isSelf: boolean;
  critical: boolean;
  spare: boolean;
  intrusive: boolean;
  fragile: boolean;
  included: boolean;
  firstSeen: number;
  lastSeen: number;
};

export type AuditObservation = {
  id: string;
  auditId: string;
  deviceId: string;
  protocol: string;
  field: string;
  value: string;
  source: string;
  observedAt: number;
};

export type AuditCheck = {
  id: string;
  auditId: string;
  deviceId: string;
  entryId: string;
  variantId: string;
  mode: SafetyMode;
  result: CveRunStatus;
  confidence: CveConfidence;
  reason: string;
  evidence: CveEvidence;
  startedAt: number;
  finishedAt: number;
};

export type AuditFinding = {
  id: string;
  auditId: string;
  deviceId: string;
  sourceKey: string;
  entryId: string | null;
  cve: string | null;
  category: string;
  severity: CveSeverity;
  confidence: CveConfidence;
  status: string;
  title: string;
  evidence: string;
  remediation: string;
  exposure: "lan" | "upnp-exposed";
  kev: boolean;
  firstSeen: number;
  lastSeen: number;
  retestOf: string | null;
};

export type AuditEvent = {
  id: string;
  auditId: string;
  kind: string;
  payload: string;
  at: number;
};

export type AuditRecord = {
  id: string;
  projectId: string;
  interface: string;
  subnet: string;
  gateway: string | null;
  level: AuditLevel;
  globalModeStart: SafetyMode;
  globalModeEnd: SafetyMode | null;
  status: AuditStatus;
  abortReason: string | null;
  attestationAt: number;
  packVersion: string;
  appVersion: string;
  startedAt: number;
  finishedAt: number | null;
  retestOf: string | null;
  devices: AuditDevice[];
  observations: AuditObservation[];
  checks: AuditCheck[];
  findings: AuditFinding[];
  events: AuditEvent[];
};

export type AuditSummary = {
  id: string;
  projectId: string;
  interface: string;
  subnet: string;
  gateway: string | null;
  level: AuditLevel;
  status: AuditStatus;
  startedAt: number;
  finishedAt: number | null;
  retestOf: string | null;
  deviceCount: number;
  findingCount: number;
};

export type AuditReport = {
  auditId: string;
  format: "markdown" | "json";
  redacted: boolean;
  path: string;
  content: string;
};

const DEMO_AUDIT_SCOPE: AuditScopeView = {
  candidates: [
    {
      interface: "test0",
      address: "192.168.1.50",
      subnet: "192.168.1.0/24",
      gateway: "192.168.1.1",
      isDefault: true,
      valid: true,
      reason: null,
    },
  ],
  notes: ["Demo backend: no live interface discovery was performed."],
};

const demoAudits: AuditRecord[] = [];

function cloneAudit(audit: AuditRecord): AuditRecord {
  return {
    ...audit,
    devices: audit.devices.map((device) => ({ ...device })),
    observations: audit.observations.map((observation) => ({ ...observation })),
    checks: audit.checks.map((check) => ({
      ...check,
      evidence: { ...check.evidence, matched: [...check.evidence.matched], failed: [...check.evidence.failed] },
    })),
    findings: audit.findings.map((finding) => ({ ...finding })),
    events: audit.events.map((event) => ({ ...event })),
  };
}

function demoAuditDevices(auditId: string, now: number): AuditDevice[] {
  return [
    {
      id: "dev-demo-router",
      auditId,
      ip: "192.168.1.1",
      mac: "00:11:22:33:44:55",
      randomizedMac: false,
      oui: "00:11:22",
      hostname: "gateway",
      deviceClass: "router",
      vendor: "Demo Networks",
      model: "Demo Router",
      firmware: null,
      identityConfidence: "likely",
      isGateway: true,
      isSelf: false,
      critical: true,
      spare: false,
      intrusive: false,
      fragile: false,
      included: true,
      firstSeen: now,
      lastSeen: now,
    },
    {
      id: "dev-demo-camera",
      auditId,
      ip: "192.168.1.42",
      mac: "a4:2b:8c:00:00:42",
      randomizedMac: false,
      oui: "A4:2B:8C",
      hostname: "camera",
      deviceClass: "camera",
      vendor: "Hikvision",
      model: "DS-2CD",
      firmware: null,
      identityConfidence: "likely",
      isGateway: false,
      isSelf: false,
      critical: false,
      spare: false,
      intrusive: false,
      fragile: true,
      included: false,
      firstSeen: now,
      lastSeen: now,
    },
    {
      id: "dev-demo-self",
      auditId,
      ip: "192.168.1.50",
      mac: "02:00:00:00:00:50",
      randomizedMac: true,
      oui: "02:00:00",
      hostname: "workbench",
      deviceClass: "unknown",
      vendor: null,
      model: null,
      firmware: null,
      identityConfidence: "likely",
      isGateway: false,
      isSelf: true,
      critical: false,
      spare: false,
      intrusive: false,
      fragile: true,
      included: false,
      firstSeen: now,
      lastSeen: now,
    },
  ];
}

export async function auditScope(): Promise<AuditScopeView> {
  if (!isTauri()) {
    return {
      candidates: DEMO_AUDIT_SCOPE.candidates.map((candidate) => ({ ...candidate })),
      notes: [...DEMO_AUDIT_SCOPE.notes],
    };
  }
  return invoke<AuditScopeView>("audit_scope");
}

export async function auditStart(
  projectId: string | null,
  subnet: string,
  level: AuditLevel,
  attestation: boolean,
): Promise<AuditRecord> {
  if (!isTauri()) {
    const mode = demoState.settings.safety_mode;
    const rank = { safe: 0, intrusive: 1, destructive: 2 } as const;
    if (!attestation) throw new Error("the ownership attestation is required before an audit starts");
    if (rank[level] > rank[mode]) {
      throw new Error(`the ${level} audit level is above the current ${mode} Safety Mode`);
    }
    if (level === "destructive") {
      throw new Error("no reviewed destructive home-audit checks are shipped; use Safe or Intrusive");
    }
    const candidate = DEMO_AUDIT_SCOPE.candidates.find((item) => item.subnet === subnet && item.valid);
    if (!candidate) throw new Error("subnet is not configured on an up RFC1918 interface");
    const now = Date.now();
    const id = `audit-demo-${now.toString(36)}`;
    const audit: AuditRecord = {
      id,
      projectId: projectId ?? demoState.settings.active_project_id ?? "scratch",
      interface: candidate.interface,
      subnet: candidate.subnet,
      gateway: candidate.gateway,
      level,
      globalModeStart: mode,
      globalModeEnd: null,
      status: "review",
      abortReason: null,
      attestationAt: now,
      packVersion: DEMO_CVE_PACK.packVersion,
      appVersion: "0.1.0",
      startedAt: now,
      finishedAt: null,
      retestOf: null,
      devices: demoAuditDevices(id, now),
      observations: [],
      checks: [],
      findings: [],
      events: [
        {
          id: `event-demo-${now.toString(36)}`,
          auditId: id,
          kind: "created",
          payload: JSON.stringify({ devices: 3, demo: true }),
          at: now,
        },
      ],
    };
    demoAudits.unshift(audit);
    return cloneAudit(audit);
  }
  return invoke<AuditRecord>("audit_start", { projectId, subnet, level, attestation });
}

export async function auditScan(
  auditId: string,
  deviceIds: string[],
  intrusiveDeviceIds: string[] = [],
): Promise<AuditRecord> {
  if (!isTauri()) {
    const index = demoAudits.findIndex((candidate) => candidate.id === auditId);
    if (index < 0) throw new Error("unknown audit");
    const current = demoAudits[index];
    if (deviceIds.length === 0) throw new Error("select at least one device to check");
    const selected = new Set(deviceIds);
    const intrusive = new Set(intrusiveDeviceIds);
    if (current.level !== "intrusive" && intrusive.size > 0) {
      throw new Error("intrusive checks require an intrusive audit level and global Safety Mode");
    }
    if ([...intrusive].some((id) => !selected.has(id))) {
      throw new Error("intrusive opt-in devices must be a subset of the selected devices");
    }
    const now = Date.now();
    const devices = current.devices.map((device) => {
      const included = selected.has(device.id);
      const intrusiveSelected = included && intrusive.has(device.id);
      if (device.id === "dev-demo-camera" && included) {
        return {
          ...device,
          deviceClass: "camera",
          vendor: "Hikvision",
          model: "DS-2CD",
          fragile: true,
          included,
          intrusive: intrusiveSelected,
        };
      }
      return { ...device, included, intrusive: intrusiveSelected };
    });
    const cameraSelected = devices.some((device) => device.id === "dev-demo-camera" && device.included);
    const observations: AuditObservation[] = cameraSelected
      ? [
          {
            id: "obs-demo-1",
            auditId,
            deviceId: "dev-demo-camera",
            protocol: "http",
            field: "title",
            value: "Hikvision Camera",
            source: "GET / :80",
            observedAt: now,
          },
          {
            id: "obs-demo-2",
            auditId,
            deviceId: "dev-demo-camera",
            protocol: "http",
            field: "server",
            value: "App-webs/",
            source: "GET / :80",
            observedAt: now,
          },
        ]
      : [];
    const checks: AuditCheck[] = cameraSelected
      ? [
          {
            id: "check-demo-1",
            auditId,
            deviceId: "dev-demo-camera",
            entryId: "CVE-2017-7921",
            variantId: "device-info-read",
            mode: "safe",
            result: "vulnerable",
            confidence: "confirmed",
            reason: "vulnerable_behavior",
            evidence: {
              baselineStatus: 401,
              probeStatus: 200,
              contentType: "application/xml",
              bodySha256: "0000000000000000000000000000000000000000000000000000000000000000",
              bodyBytes: 128,
              matched: ["status", "contentType", "bodyAll"],
              failed: [],
              requestsSent: 2,
              durationMs: 12,
            },
            startedAt: now,
            finishedAt: now,
          },
        ]
      : [];
    const findings: AuditFinding[] = cameraSelected
      ? [
          {
            id: "finding-demo-1",
            auditId,
            deviceId: "dev-demo-camera",
            sourceKey: "cve:CVE-2017-7921",
            entryId: "CVE-2017-7921",
            cve: "CVE-2017-7921",
            category: "cve",
            severity: "critical",
            confidence: "confirmed",
            status: "open",
            title: "Hikvision camera and NVR authentication bypass",
            evidence:
              "The curated check matched its product-specific vulnerable behavior. Baseline HTTP 401, probe HTTP 200, body SHA-256 0000000000000000000000000000000000000000000000000000000000000000 (128 bytes). The response body was hashed and discarded.",
            remediation:
              "Update the camera or NVR to the current Hikvision firmware for its exact model, then restrict management access to the local network. If the model is no longer supported, replace it or isolate it on a dedicated VLAN.",
            exposure: "lan",
            kev: true,
            firstSeen: now,
            lastSeen: now,
            retestOf: null,
          },
          {
            id: "finding-demo-2",
            auditId,
            deviceId: "dev-demo-camera",
            sourceKey: "config:http-plaintext",
            entryId: null,
            cve: null,
            category: "config",
            severity: "low",
            confidence: "confirmed",
            status: "open",
            title: "Management page is served over plaintext HTTP",
            evidence: "HTTP on port 80 answered with status 200. TLS was not checked in this build.",
            remediation:
              "Enable HTTPS for the management interface and avoid logging in over plaintext HTTP.",
            exposure: "lan",
            kev: false,
            firstSeen: now,
            lastSeen: now,
            retestOf: null,
          },
        ]
      : [];
    const completed: AuditRecord = {
      ...current,
      globalModeEnd: demoState.settings.safety_mode,
      status: "completed",
      finishedAt: now,
      devices,
      observations,
      checks,
      findings,
      events: [
        ...current.events,
        {
          id: "event-demo-scan",
          auditId,
          kind: "scan_completed",
          payload: JSON.stringify({ demo: true }),
          at: now,
        },
      ],
    };
    demoAudits[index] = completed;
    return cloneAudit(completed);
  }
  return invoke<AuditRecord>("audit_scan", { auditId, deviceIds, intrusiveDeviceIds });
}

export async function auditRetest(auditId: string, attestation: boolean): Promise<AuditRecord> {
  if (!isTauri()) {
    const previous = demoAudits.find((candidate) => candidate.id === auditId);
    if (!previous) throw new Error("unknown audit");
    if (!attestation) throw new Error("the ownership attestation is required before a retest starts");
    if (previous.level === "destructive") {
      throw new Error("no reviewed destructive home-audit checks are shipped");
    }
    const mode = demoState.settings.safety_mode;
    const rank = { safe: 0, intrusive: 1, destructive: 2 } as const;
    if (rank[previous.level] > rank[mode]) {
      throw new Error(`the retest level ${previous.level} is above the current ${mode} Safety Mode`);
    }
    const now = Date.now();
    const id = `audit-demo-${now.toString(36)}-${demoAudits.length + 1}`;
    const audit: AuditRecord = {
      ...previous,
      id,
      globalModeStart: mode,
      globalModeEnd: null,
      status: "review",
      abortReason: null,
      attestationAt: now,
      startedAt: now,
      finishedAt: null,
      retestOf: previous.id,
      devices: previous.devices.map((device) => ({
        ...device,
        auditId: id,
        included: device.isSelf ? false : device.included,
        intrusive: device.isSelf ? false : device.included && device.intrusive,
        firstSeen: now,
        lastSeen: now,
      })),
      observations: [],
      checks: [],
      findings: [],
      events: [
        {
          id: `event-demo-${now.toString(36)}`,
          auditId: id,
          kind: "created",
          payload: JSON.stringify({ devices: previous.devices.length, retestOf: previous.id, demo: true }),
          at: now,
        },
      ],
    };
    demoAudits.unshift(audit);
    return cloneAudit(audit);
  }
  return invoke<AuditRecord>("audit_retest", { auditId, attestation });
}

export async function auditGet(auditId: string): Promise<AuditRecord> {
  if (!isTauri()) {
    const audit = demoAudits.find((candidate) => candidate.id === auditId);
    if (!audit) throw new Error("unknown audit");
    return cloneAudit(audit);
  }
  return invoke<AuditRecord>("audit_get", { auditId });
}

export async function auditList(projectId?: string, limit = 20): Promise<AuditSummary[]> {
  if (!isTauri()) {
    return demoAudits
      .filter((audit) => !projectId || audit.projectId === projectId)
      .slice(0, limit)
      .map((audit) => ({
        id: audit.id,
        projectId: audit.projectId,
        interface: audit.interface,
        subnet: audit.subnet,
        gateway: audit.gateway,
        level: audit.level,
        status: audit.status,
        startedAt: audit.startedAt,
        finishedAt: audit.finishedAt,
        retestOf: audit.retestOf,
        deviceCount: audit.devices.length,
        findingCount: audit.findings.length,
      }));
  }
  return invoke<AuditSummary[]>("audit_list", { projectId, limit });
}

export async function auditDelete(auditId: string): Promise<void> {
  if (!isTauri()) {
    const index = demoAudits.findIndex((candidate) => candidate.id === auditId);
    if (index >= 0) demoAudits.splice(index, 1);
    return;
  }
  await invoke("audit_delete", { auditId });
}

export async function auditReport(
  auditId: string,
  format: "markdown" | "json",
  redacted: boolean,
): Promise<AuditReport> {
  if (!isTauri()) {
    const audit = demoAudits.find((candidate) => candidate.id === auditId);
    if (!audit) throw new Error("unknown audit");
    const content =
      format === "json"
        ? JSON.stringify(
            {
              title: "Home Network Audit",
              demo: true,
              redacted,
              devices: audit.devices.map((device) => ({
                ip: device.ip,
                deviceClass: device.deviceClass,
                vendor: device.vendor,
                model: device.model,
                ...(redacted ? {} : { mac: device.mac, hostname: device.hostname }),
              })),
              findings: audit.findings,
            },
            null,
            2,
          )
        : `# Home Network Audit\n\nDemo report (${redacted ? "share export, redacted" : "local"}) for ${audit.subnet}.\nFindings: ${audit.findings.length}\n`;
    return {
      auditId,
      format,
      redacted,
      path: `/tmp/crucible-demo-audit-${redacted ? "share" : "local"}.${format === "json" ? "json" : "md"}`,
      content,
    };
  }
  return invoke<AuditReport>("audit_report", { auditId, format, redacted });
}
