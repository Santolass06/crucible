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
  kind: "project" | "tool" | "job";
  id: string;
  title: string;
  snippet: string;
  projectId: string | null;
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
        hits.push({ kind: "project", id: project.id, title: project.name, snippet: project.scope, projectId: project.id });
      }
    }
    for (const tool of DEMO_TOOLS) {
      if (`${tool.id} ${tool.binary} ${tool.version ?? ""}`.toLowerCase().includes(needle)) {
        hits.push({ kind: "tool", id: tool.id, title: tool.id, snippet: `${tool.binary} ${tool.version ?? ""}`.trim(), projectId: null });
      }
    }
    for (const job of demoState.jobs) {
      if (`${job.tool} ${job.args.join(" ")}`.toLowerCase().includes(needle)) {
        hits.push({ kind: "job", id: job.id, title: `${job.tool} ${job.args.join(" ")}`, snippet: job.status, projectId: job.projectId });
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
