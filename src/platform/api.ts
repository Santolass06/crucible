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

export type BlePrivacyLevel = "a" | "b" | "c";
export type Language = "en" | "pt-PT";

export type Settings = {
  safety_mode: SafetyMode;
  terms_accepted_version: string | null;
  theme: "dark" | "light";
  active_project_id: string | null;
  ble_privacy_level: BlePrivacyLevel;
  allow_unsigned_lab_packages: boolean;
  language: Language;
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

export type SetupStatus = {
  polkit_policy: boolean;
  polkit_agent: boolean;
  sudo_rule: boolean | null;
};

export type DoctorReport = {
  tools: ToolReport[];
  adapters: Adapter[];
  helper: boolean;
  disk_free_gb: number;
  stale_netns: boolean;
  setup: SetupStatus;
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
  { id: "msfvenom", binary: "/opt/metasploit/msfvenom", installed: false, version: null, required: false },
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
    ble_privacy_level: "a",
    allow_unsigned_lab_packages: false,
    language: "en",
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

export async function setBlePrivacyLevel(level: BlePrivacyLevel): Promise<void> {
  if (!isTauri()) {
    demoState.settings.ble_privacy_level = level;
    return;
  }
  await invoke("set_ble_privacy_level", { level });
}

export async function setLabPackagePolicy(allowUnsigned: boolean): Promise<void> {
  if (!isTauri()) {
    demoState.settings.allow_unsigned_lab_packages = allowUnsigned;
    return;
  }
  await invoke("set_lab_package_policy", { allowUnsigned });
}

export async function setLanguage(language: Language): Promise<Settings> {
  if (!isTauri()) {
    demoState.settings.language = language;
    return { ...demoState.settings };
  }
  return invoke<Settings>("set_language", { language });
}

export async function doctor(): Promise<DoctorReport> {
  if (!isTauri()) {
    return {
      tools: cloneTools(DEMO_TOOLS),
      adapters: cloneAdapters(DEMO_ADAPTERS),
      helper: true,
      disk_free_gb: 42.6,
      stale_netns: false,
      setup: {
        polkit_policy: true,
        polkit_agent: true,
        sudo_rule: null,
      },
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

export type ArsenalTemplate = {
  schema: string;
  id: string;
  name: string;
  description: string;
  mode: SafetyMode;
  command: string;
  args: string[];
  variables: string[];
  requires: string[];
  risk: string;
  timeoutMs: number;
  warning: string | null;
  references: string[];
};

export type ArsenalPlan = {
  templateId: string;
  name: string;
  description: string;
  mode: SafetyMode;
  risk: string;
  tool: string;
  args: string[];
  timeoutMs: number;
  warning: string | null;
  references: string[];
};

export type ArsenalRunRecord = {
  id: string;
  projectId: string;
  templateId: string;
  name: string;
  mode: SafetyMode;
  tool: string;
  args: string[];
  jobId: string;
  startedAt: number;
};

const DEMO_ARSENAL_TEMPLATES: ArsenalTemplate[] = [
  {
    schema: "crucible.arsenal/v1",
    id: "tcp-port-check",
    name: "TCP port check",
    description: "Read-only TCP connect check against one port on the target.",
    mode: "safe",
    command: "nmap",
    args: ["-sT", "-Pn", "-n", "-p", "{PORT}", "{IP}"],
    variables: ["IP", "PORT"],
    requires: ["nmap"],
    risk: "read-only",
    timeoutMs: 60000,
    warning: null,
    references: ["https://nmap.org/book/man-briefoptions.html"],
  },
];

function demoResolveArsenal(templateId: string, values: Record<string, string>): ArsenalPlan {
  const template = DEMO_ARSENAL_TEMPLATES.find((candidate) => candidate.id === templateId);
  if (!template) throw new Error(`unknown Arsenal template: ${templateId}`);
  if (Object.keys(values).sort().join(",") !== [...template.variables].sort().join(",")) {
    throw new Error("Arsenal template values must supply exactly the declared variables");
  }
  const args = template.args.map((argument) =>
    argument.replace(/\{([A-Z_]+)\}/g, (match, name: string) => values[name] ?? match),
  );
  return {
    templateId: template.id,
    name: template.name,
    description: template.description,
    mode: template.mode,
    risk: template.risk,
    tool: template.command,
    args,
    timeoutMs: template.timeoutMs,
    warning: template.warning,
    references: [...template.references],
  };
}

export async function arsenalTemplates(): Promise<ArsenalTemplate[]> {
  if (!isTauri()) return DEMO_ARSENAL_TEMPLATES.map((template) => ({ ...template, args: [...template.args] }));
  return invoke<ArsenalTemplate[]>("arsenal_templates");
}

export async function arsenalPlan(
  templateId: string,
  values: Record<string, string>,
): Promise<ArsenalPlan> {
  if (!isTauri()) return demoResolveArsenal(templateId, values);
  return invoke<ArsenalPlan>("arsenal_plan", { templateId, values });
}

export async function arsenalRun(
  templateId: string,
  values: Record<string, string>,
  confirmed: boolean,
  projectId?: string,
): Promise<ArsenalRunRecord> {
  if (!isTauri()) {
    if (!confirmed) throw new Error("review and confirm the resolved Arsenal command before running");
    const plan = demoResolveArsenal(templateId, values);
    const now = Date.now();
    const jobId = `demo-job-${demoState.jobs.length + 1}`;
    demoState.jobs.unshift({
      id: jobId,
      projectId: projectId ?? demoState.settings.active_project_id ?? "scratch",
      tool: plan.tool,
      args: [...plan.args],
      cwd: null,
      status: "exited",
      exitCode: 0,
      startedAt: now,
      finishedAt: now,
      outputPath: null,
    });
    return {
      id: `arsenal-demo-${now}`,
      projectId: projectId ?? "scratch",
      templateId,
      name: plan.name,
      mode: plan.mode,
      tool: plan.tool,
      args: plan.args,
      jobId,
      startedAt: now,
    };
  }
  return invoke<ArsenalRunRecord>("arsenal_run", { templateId, values, confirmed, projectId });
}

export async function arsenalRuns(projectId?: string, limit = 20): Promise<ArsenalRunRecord[]> {
  if (!isTauri()) return [];
  return invoke<ArsenalRunRecord[]>("arsenal_runs", { projectId, limit });
}

export type HydraService = {
  id: string;
  label: string;
  defaultPort: number;
};

export type HydraRequest = {
  target: string;
  service: string;
  port?: number | null;
  username?: string | null;
  userlistId?: string | null;
  password?: string | null;
  wordlistId?: string | null;
  tasks?: number | null;
  timeoutMs?: number | null;
};

export type HydraPlan = {
  target: string;
  service: string;
  port: number;
  tasks: number;
  timeoutMs: number;
  args: string[];
};

export type HydraFinding = {
  port: number;
  service: string;
  host: string;
  login: string;
  password: string;
};

const DEMO_HYDRA_SERVICES: HydraService[] = [
  { id: "ssh", label: "SSH", defaultPort: 22 },
  { id: "ftp", label: "FTP", defaultPort: 21 },
  { id: "rdp", label: "RDP", defaultPort: 3389 },
  { id: "smb", label: "SMB", defaultPort: 445 },
  { id: "mysql", label: "MySQL", defaultPort: 3306 },
  { id: "postgres", label: "PostgreSQL", defaultPort: 5432 },
  { id: "telnet", label: "Telnet", defaultPort: 23 },
  { id: "smtp", label: "SMTP", defaultPort: 25 },
  { id: "pop3", label: "POP3", defaultPort: 110 },
  { id: "imap", label: "IMAP", defaultPort: 143 },
  { id: "vnc", label: "VNC", defaultPort: 5900 },
  { id: "http-get", label: "HTTP GET", defaultPort: 80 },
  { id: "https-get", label: "HTTPS GET", defaultPort: 443 },
];

export async function hydraServices(): Promise<HydraService[]> {
  if (!isTauri()) return DEMO_HYDRA_SERVICES.map((service) => ({ ...service }));
  return invoke<HydraService[]>("hydra_services");
}

export async function hydraPlan(request: HydraRequest): Promise<HydraPlan> {
  if (!isTauri()) {
    const service = DEMO_HYDRA_SERVICES.find((candidate) => candidate.id === request.service);
    if (!service) throw new Error(`unknown Hydra service: ${request.service}`);
    if (!request.target || /\s/.test(request.target) || request.target.startsWith("-")) {
      throw new Error("target must be one host or IP address without spaces");
    }
    if ((request.username ? 1 : 0) + (request.userlistId ? 1 : 0) !== 1) {
      throw new Error("provide exactly one username or username list");
    }
    if ((request.password ? 1 : 0) + (request.wordlistId ? 1 : 0) !== 1) {
      throw new Error("provide exactly one password or password list");
    }
    const port = request.port ?? service.defaultPort;
    const tasks = request.tasks ?? 4;
    const loginArgs = request.username ? ["-l", request.username] : ["-L", `/tmp/wordlists/${request.userlistId}`];
    const passwordArgs = request.password ? ["-p", request.password] : ["-P", `/tmp/wordlists/${request.wordlistId}`];
    return {
      target: request.target,
      service: service.id,
      port,
      tasks,
      timeoutMs: request.timeoutMs ?? 300000,
      args: ["-t", String(tasks), "-f", "-I", ...loginArgs, ...passwordArgs, `${service.id}://${request.target}:${port}`],
    };
  }
  return invoke<HydraPlan>("hydra_plan", { request });
}

export async function hydraParseOutput(text: string): Promise<HydraFinding[]> {
  if (!isTauri()) {
    return [{
      port: 22,
      service: "ssh",
      host: "127.0.0.1",
      login: "demo",
      password: "demo",
    }].filter(() => text.trim().length > 0);
  }
  return invoke<HydraFinding[]>("hydra_parse_output", { text });
}

export type CameradarPlan = {
  target: string;
  args: string[];
  timeoutMs: number;
};

export type CameraCredential = {
  camera: string | null;
  username: string;
  password: string;
};

export type CameradarReport = {
  target: string;
  cameras: string[];
  credentials: CameraCredential[];
};

export type CameradarExportView = {
  format: string;
  redacted: boolean;
  path: string;
  content: string;
  sha256: string;
};

export async function cameradarPlan(target: string): Promise<CameradarPlan> {
  if (!isTauri()) {
    if (!target || /\s/.test(target) || target.includes("/")) {
      throw new Error("target must be a valid IPv4 address or hostname");
    }
    return { target, args: ["--targets", target, "--ui", "plain"], timeoutMs: 600000 };
  }
  return invoke<CameradarPlan>("cameradar_plan", { target });
}

export async function cameradarParseOutput(target: string, text: string): Promise<CameradarReport> {
  if (!isTauri()) {
    const cameras = Array.from(new Set(text.match(/rtsp:\/\/[^\s"')]+/g) ?? []));
    return { target, cameras, credentials: [] };
  }
  return invoke<CameradarReport>("cameradar_parse_output", { target, text });
}

export async function cameradarExport(
  report: CameradarReport,
  format: "markdown" | "json",
  redacted: boolean,
): Promise<CameradarExportView> {
  if (!isTauri()) {
    const content = JSON.stringify({ ...report, redacted });
    return {
      format,
      redacted,
      path: `/tmp/crucible-demo-cameradar-${Date.now()}.${format === "json" ? "json" : "md"}`,
      content,
      sha256: "0".repeat(64),
    };
  }
  return invoke<CameradarExportView>("cameradar_export", { report, format, redacted });
}

export type ProjectReportView = {
  projectId: string;
  format: string;
  redacted: boolean;
  path: string;
  content: string;
  sha256: string;
  evidenceCount: number;
  generatedAt: number;
};

export async function reportBuild(
  projectId: string,
  format: "markdown" | "json",
  redacted: boolean,
): Promise<ProjectReportView> {
  if (!isTauri()) {
    const now = Date.now();
    return {
      projectId,
      format,
      redacted,
      path: `/tmp/crucible-demo-report-${now}.${format === "json" ? "json" : "md"}`,
      content: `# Project evidence report\n\nRedacted: ${redacted}\n`,
      sha256: "0".repeat(64),
      evidenceCount: 0,
      generatedAt: now,
    };
  }
  return invoke<ProjectReportView>("report_build", { projectId, format, redacted });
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
  source: string;
  packSha256: string;
  signerFingerprint: string | null;
  installedAt: number | null;
  entries: CveEntry[];
};

export type CvePackUpdatePreview = {
  path: string;
  envelopeSha256: string;
  packSha256: string;
  packVersion: string;
  currentPackVersion: string;
  minAppVersion: string;
  publishedAt: string;
  sourcesFetchedAt: string;
  entriesSha256: string;
  entryCount: number;
  variantCount: number;
  newer: boolean;
  signerFingerprint: string;
  payloadBytes: number;
};

export type UpdateSigner = {
  publicKey: string;
  fingerprint: string;
};

export type AppUpdateAsset = {
  name: string;
  url: string;
  sha256: string;
  sizeBytes: number;
};

export type AppUpdateView = {
  currentVersion: string;
  latestVersion: string;
  newer: boolean;
  publishedAt: string;
  notes: string;
  assets: AppUpdateAsset[];
  signerFingerprint: string;
  manifestSha256: string;
  checkedAt: number;
};

export type AboutDocument = {
  id: string;
  title: string;
  bytes: number;
  sha256: string;
  content: string;
};

export type AboutInfo = {
  name: string;
  version: string;
  license: string;
  upstreamProject: string;
  upstreamUrl: string;
  upstreamCommit: string;
  upstreamLicense: string;
  documents: AboutDocument[];
};

export type DataCounts = {
  projects: number;
  jobs: number;
  audits: number;
  cveRuns: number;
  arsenalRuns: number;
  wifiHandshakes: number;
  wordlists: number;
  crackRuns: number;
  msfModules: number;
  msfPayloads: number;
  msfLabSessions: number;
  labSessions: number;
  labPackages: number;
  bleDevices: number;
  bleHfpRecordings: number;
  geomacPins: number;
  cvePackUpdates: number;
};

export type DataCategory = {
  id: string;
  bytes: number;
  files: number;
  path: string;
};

export type DataInventory = {
  configDir: string;
  dataDir: string;
  stateDir: string;
  totalBytes: number;
  totalFiles: number;
  categories: DataCategory[];
  counts: DataCounts;
};

export type DataCleanupReport = {
  removedFiles: number;
  removedBytes: number;
  rowsCleared: number;
  settingsReset: boolean;
  completedAt: number;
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

const EMPTY_DATA_COUNTS: DataCounts = {
  projects: 1,
  jobs: 0,
  audits: 0,
  cveRuns: 0,
  arsenalRuns: 0,
  wifiHandshakes: 0,
  wordlists: 0,
  crackRuns: 0,
  msfModules: 0,
  msfPayloads: 0,
  msfLabSessions: 0,
  labSessions: 0,
  labPackages: 0,
  bleDevices: 0,
  bleHfpRecordings: 0,
  geomacPins: 0,
  cvePackUpdates: 0,
};

const DEMO_UPDATE_NOTES =
  "Demo release notes. Run the desktop build to verify the signed release manifest from the fixed HTTPS URL.";

const DEMO_APP_UPDATE: AppUpdateView = {
  currentVersion: "0.1.0",
  latestVersion: "0.1.0",
  newer: false,
  publishedAt: "2026-12-17",
  notes: DEMO_UPDATE_NOTES,
  assets: [],
  signerFingerprint: "bd26765bad87c30b",
  manifestSha256: "demo",
  checkedAt: 0,
};

const DEMO_ABOUT: AboutInfo = {
  name: "Crucible",
  version: "0.1.0",
  license: "GPL-3.0-only",
  upstreamProject: "StrykerOSS",
  upstreamUrl: "https://github.com/zalexdev/strykerapp",
  upstreamCommit: "7590566",
  upstreamLicense: "GNU General Public License v3.0",
  documents: [
    {
      id: "license",
      title: "GNU General Public License v3.0",
      bytes: 0,
      sha256: "demo",
      content: "The desktop build embeds the repository LICENSE, ATTRIBUTION.md, THIRD-PARTY-NOTICES.md and TERMS.md.",
    },
  ],
};

function demoInventory(): DataInventory {
  return {
    configDir: "~/.config/crucible",
    dataDir: "~/.local/share/crucible",
    stateDir: "~/.local/state/crucible",
    totalBytes: 0,
    totalFiles: 0,
    categories: [],
    counts: { ...EMPTY_DATA_COUNTS },
  };
}

const DEMO_CVE_PACK: CvePackView = {
  schema: "crucible.cve-pack/v1",
  packVersion: "2026.12.1",
  publishedAt: "2026-12-14",
  sourcesFetchedAt: "2026-12-14",
  license: "GPL-3.0-or-later",
  entriesSha256: "demo",
  mode: "safe",
  source: "bundled",
  packSha256: "demo",
  signerFingerprint: null,
  installedAt: null,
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

export async function cvePackUpdatePreview(path: string): Promise<CvePackUpdatePreview> {
  if (!isTauri()) {
    throw new Error("CVE pack update preview requires the desktop build with a signed update file.");
  }
  return invoke<CvePackUpdatePreview>("cve_pack_update_preview", { path });
}

export async function cvePackUpdateInstall(
  path: string,
  confirmed: boolean,
): Promise<CvePackView> {
  if (!isTauri()) {
    throw new Error("CVE pack update install requires the desktop build with a signed update file.");
  }
  return invoke<CvePackView>("cve_pack_update_install", { path, confirmed });
}

export async function cvePackUpdateReset(): Promise<CvePackView> {
  if (!isTauri()) {
    return cvePack();
  }
  return invoke<CvePackView>("cve_pack_update_reset");
}

export async function updateSigningKey(): Promise<UpdateSigner> {
  if (!isTauri()) {
    return { publicKey: "demo", fingerprint: "bd26765bad87c30b" };
  }
  return invoke<UpdateSigner>("update_signing_key");
}

export async function appUpdateCheck(): Promise<AppUpdateView> {
  if (!isTauri()) {
    return { ...DEMO_APP_UPDATE, checkedAt: Date.now() };
  }
  return invoke<AppUpdateView>("app_update_check");
}

export async function aboutDocuments(): Promise<AboutInfo> {
  if (!isTauri()) {
    return {
      ...DEMO_ABOUT,
      documents: DEMO_ABOUT.documents.map((document) => ({ ...document })),
    };
  }
  return invoke<AboutInfo>("about_documents");
}

export async function dataInventory(): Promise<DataInventory> {
  if (!isTauri()) {
    return demoInventory();
  }
  return invoke<DataInventory>("data_inventory");
}

export async function dataDeleteAll(confirm: string): Promise<DataCleanupReport> {
  if (!isTauri()) {
    if (confirm.trim() !== "DELETE") {
      throw new Error("type DELETE exactly to confirm deleting all local Crucible data");
    }
    demoState.settings = {
      safety_mode: "safe",
      terms_accepted_version: null,
      theme: "dark",
      active_project_id: null,
      ble_privacy_level: "a",
      allow_unsigned_lab_packages: false,
      language: "en",
    };
    demoState.projects = DEMO_PROJECTS.map((project) => ({ ...project }));
    demoState.jobs = [];
    return {
      removedFiles: 0,
      removedBytes: 0,
      rowsCleared: 0,
      settingsReset: true,
      completedAt: Date.now(),
    };
  }
  return invoke<DataCleanupReport>("data_delete_all", { confirm });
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

export type AdapterIdentity = {
  mac: string;
  phy: string;
  usbPath: string;
};

export type SavedAdapter = {
  identity: AdapterIdentity;
  shared: boolean;
  savedAt: number;
};

export type ProbeRecord = {
  identity: AdapterIdentity;
  shared: boolean;
  monitorProven: boolean;
  injectionProven: boolean;
  detail: string;
  checkedAt: number;
};

export type WifiAdapter = {
  name: string;
  driver: string;
  bus: "usb" | "pci" | "other";
  mac: string;
  permanentMac: string;
  phy: string;
  usbPath: string;
  modes: string[];
  internal: boolean;
  monitorSupported: boolean;
  netnsSupported: boolean;
  rfkillIndex: number | null;
  rfkillSoft: boolean;
  rfkillHard: boolean;
  eligibleIsolated: boolean;
  eligibleShared: boolean;
  reason: string | null;
};

export type WifiInventory = {
  adapters: WifiAdapter[];
  selection: SavedAdapter | null;
  probe: ProbeRecord | null;
  helperInstalled: boolean;
  staleNetns: boolean;
};

export type WifiSessionView = {
  helperInstalled: boolean;
  active: boolean;
  shared: boolean;
  phase: string;
  adapter: AdapterIdentity | null;
  monitor: boolean;
  monitorAvailable: boolean;
  channel: number | null;
  injectionProven: boolean;
  namespaceExists: boolean;
  stale: boolean;
  recovered: boolean | null;
  internalDefaultIntact: boolean | null;
};

export type WifiAp = {
  bssid: string;
  ssid: string;
  frequency: number;
  channel: number;
  signalDbm: number;
  security: string;
  privacy: boolean;
  cipher: string;
  authentication: string;
  width: string;
  wps: boolean;
  clients: number;
};

export type WifiClient = {
  mac: string;
  bssid: string;
  signalDbm: number;
  packets: number;
  probedSsids: string[];
};

export type AirodumpSnapshot = {
  aps: WifiAp[];
  clients: WifiClient[];
};

export type WifiScanResult = {
  aps: WifiAp[];
  scannedAt: number;
  jobId: string;
};

export type HandshakeRecord = {
  id: string;
  projectId: string;
  name: string;
  bssid: string | null;
  ssid: string | null;
  channel: number | null;
  kind: string;
  hashType: string;
  source: string;
  path: string;
  sha256: string;
  sizeBytes: number;
  status: string;
  verifyDetail: string;
  cracked: boolean;
  passphrase: string | null;
  crackStatus: string;
  crackTool: string | null;
  crackMessage: string | null;
  createdAt: number;
  updatedAt: number;
  crackedAt: number | null;
};

export type WifiCaptureResult = {
  handshake: HandshakeRecord;
  snapshot: AirodumpSnapshot;
  jobId: string;
};

export type WifiCommandResult = {
  stdout: string;
  stderr: string;
  exitCode: number | null;
  jobId: string | null;
};

export type WpsEvent = {
  kind: string;
  bssid: string;
  stage: string;
  message: string;
};

export type WpsRunResult = {
  events: WpsEvent[];
  eventLines: string[];
  status: string;
  detail: string;
  jobId: string;
};

export type WordlistRecord = {
  id: string;
  name: string;
  path: string;
  source: string;
  sha256: string;
  sizeBytes: number;
  lineCount: number;
  createdAt: number;
};

export type WordlistPreview = {
  id: string;
  lines: string[];
  truncated: boolean;
};

export type CrackRunRecord = {
  id: string;
  handshakeId: string;
  wordlistId: string | null;
  tool: string;
  hashType: string;
  status: string;
  message: string;
  startedAt: number;
  finishedAt: number;
};

export type CrackResult = {
  handshake: HandshakeRecord;
  run: CrackRunRecord;
};

const DEMO_WIFI_ADAPTERS: WifiAdapter[] = [
  {
    name: "wlx-crucible0",
    driver: "mt76x2u",
    bus: "usb",
    mac: "02:00:00:00:01:01",
    permanentMac: "02:00:00:00:01:01",
    phy: "phy0",
    usbPath: "usb2/2-1/2-1:1.0",
    modes: ["managed", "monitor", "AP", "IBSS", "mesh", "P2P"],
    internal: false,
    monitorSupported: true,
    netnsSupported: true,
    rfkillIndex: 2,
    rfkillSoft: false,
    rfkillHard: false,
    eligibleIsolated: true,
    eligibleShared: true,
    reason: null,
  },
  {
    name: "wlo1",
    driver: "rtw89",
    bus: "pci",
    mac: "02:00:00:00:01:02",
    permanentMac: "02:00:00:00:01:02",
    phy: "phy1",
    usbPath: "pci0000:00/0000:02:00.0",
    modes: ["managed", "monitor", "AP"],
    internal: true,
    monitorSupported: true,
    netnsSupported: true,
    rfkillIndex: 1,
    rfkillSoft: false,
    rfkillHard: false,
    eligibleIsolated: false,
    eligibleShared: true,
    reason: "internal or default-route adapter: use Shared adapter with explicit opt-in",
  },
];

const demoWifi: {
  selection: SavedAdapter | null;
  probe: ProbeRecord | null;
  session: WifiSessionView;
  scan: WifiScanResult | null;
  handshakes: HandshakeRecord[];
  wordlists: WordlistRecord[];
  preview: WordlistPreview | null;
  crackRuns: CrackRunRecord[];
} = {
  selection: null,
  probe: null,
  session: {
    helperInstalled: true,
    active: false,
    shared: false,
    phase: "host",
    adapter: null,
    monitor: false,
    monitorAvailable: false,
    channel: null,
    injectionProven: false,
    namespaceExists: false,
    stale: false,
    recovered: null,
    internalDefaultIntact: null,
  },
  scan: null,
  handshakes: [],
  wordlists: [],
  preview: null,
  crackRuns: [],
};

function cloneSession(session: WifiSessionView): WifiSessionView {
  return { ...session, adapter: session.adapter ? { ...session.adapter } : null };
}

export async function wifiInventory(): Promise<WifiInventory> {
  if (!isTauri()) {
    return {
      adapters: DEMO_WIFI_ADAPTERS.map((adapter) => ({ ...adapter, modes: [...adapter.modes] })),
      selection: demoWifi.selection ? { ...demoWifi.selection, identity: { ...demoWifi.selection.identity } } : null,
      probe: demoWifi.probe,
      helperInstalled: true,
      staleNetns: demoWifi.session.stale,
    };
  }
  return invoke<WifiInventory>("wifi_inventory");
}

export async function wifiSelectAdapter(
  mac: string,
  phy: string,
  shared: boolean,
  sharedAck: boolean,
): Promise<WifiInventory> {
  if (!isTauri()) {
    const adapter = DEMO_WIFI_ADAPTERS.find((item) => item.phy === phy && item.permanentMac === mac);
    if (!adapter) throw new Error("adapter is no longer present with that fingerprint");
    if (shared && !sharedAck) throw new Error("shared adapter mode requires explicit acknowledgement");
    if (!shared && !adapter.eligibleIsolated) throw new Error("the internal or non-USB adapter cannot be isolated");
    demoWifi.selection = {
      identity: { mac: adapter.permanentMac, phy: adapter.phy, usbPath: adapter.usbPath },
      shared,
      savedAt: Date.now(),
    };
    demoWifi.probe = null;
    return wifiInventory();
  }
  return invoke<WifiInventory>("wifi_select_adapter", { mac, phy, shared, sharedAck });
}

export async function wifiStatus(): Promise<WifiSessionView> {
  if (!isTauri()) return cloneSession(demoWifi.session);
  return invoke<WifiSessionView>("wifi_status");
}

export async function wifiStart(): Promise<WifiSessionView> {
  if (!isTauri()) {
    if (!demoWifi.selection) throw new Error("select a WiFi adapter before starting a session");
    demoWifi.session = {
      helperInstalled: true,
      active: true,
      shared: demoWifi.selection.shared,
      phase: "isolated",
      adapter: { ...demoWifi.selection.identity },
      monitor: false,
      monitorAvailable: false,
      channel: null,
      injectionProven: false,
      namespaceExists: !demoWifi.selection.shared,
      stale: false,
      recovered: null,
      internalDefaultIntact: null,
    };
    return cloneSession(demoWifi.session);
  }
  return invoke<WifiSessionView>("wifi_start");
}

export async function wifiMonitor(channel: number): Promise<WifiSessionView> {
  if (!isTauri()) {
    if (!demoWifi.session.active) throw new Error("no active WiFi session");
    demoWifi.session = {
      ...demoWifi.session,
      phase: "monitor",
      monitor: true,
      monitorAvailable: true,
      channel,
    };
    return cloneSession(demoWifi.session);
  }
  return invoke<WifiSessionView>("wifi_monitor", { channel });
}

export async function wifiScan(projectId?: string): Promise<WifiScanResult> {
  if (!isTauri()) {
    const now = Date.now();
    const result: WifiScanResult = {
      aps: [
        { bssid: "02:00:00:00:00:01", ssid: "Demo Lab", frequency: 2437, channel: 6, signalDbm: -44, security: "WPA2", privacy: true, cipher: "CCMP", authentication: "PSK", width: "20 MHz", wps: true, clients: 1 },
        { bssid: "02:00:00:00:00:02", ssid: "Demo Guest", frequency: 5180, channel: 36, signalDbm: -68, security: "WPA3", privacy: true, cipher: "CCMP", authentication: "SAE", width: "80 MHz", wps: false, clients: 0 },
      ],
      scannedAt: now,
      jobId: "demo-wifi-scan",
    };
    demoWifi.scan = result;
    return { ...result, aps: result.aps.map((ap) => ({ ...ap })) };
  }
  return invoke<WifiScanResult>("wifi_scan", { projectId });
}

export async function wifiProbe(): Promise<WifiSessionView> {
  if (!isTauri()) {
    if (!demoWifi.session.monitor) throw new Error("enable monitor mode before probing injection");
    demoWifi.session = { ...demoWifi.session, injectionProven: true };
    if (demoWifi.selection) {
      demoWifi.probe = {
        identity: { ...demoWifi.selection.identity },
        shared: demoWifi.selection.shared,
        monitorProven: true,
        injectionProven: true,
        detail: "Demo injection probe passed",
        checkedAt: Date.now(),
      };
    }
    return cloneSession(demoWifi.session);
  }
  return invoke<WifiSessionView>("wifi_probe");
}

export async function wifiCapture(
  projectId: string | null,
  channel: number,
  bssid: string | null,
  durationMs: number,
): Promise<WifiCaptureResult> {
  if (!isTauri()) {
    const now = Date.now();
    const id = `hs-demo-${now.toString(36)}`;
    const handshake: HandshakeRecord = {
      id,
      projectId: projectId ?? "scratch",
      name: "Demo Lab capture",
      bssid: bssid ?? "02:00:00:00:00:01",
      ssid: "Demo Lab",
      channel,
      kind: "pcap",
      hashType: "wpa-handshake",
      source: "capture",
      path: `/tmp/crucible-demo-${id}.cap`,
      sha256: "0".repeat(64),
      sizeBytes: 2048,
      status: "verified",
      verifyDetail: "1 handshake",
      cracked: false,
      passphrase: null,
      crackStatus: "idle",
      crackTool: null,
      crackMessage: null,
      createdAt: now,
      updatedAt: now,
      crackedAt: null,
    };
    demoWifi.handshakes.unshift(handshake);
    return {
      handshake,
      snapshot: { aps: demoWifi.scan?.aps ?? [], clients: [] },
      jobId: "demo-wifi-capture",
    };
  }
  return invoke<WifiCaptureResult>("wifi_capture", { projectId, channel, bssid, durationMs });
}

export async function wifiDeauth(
  projectId: string | null,
  bssid: string,
  client: string | null,
  count: number,
  broadcast: boolean,
  channel: number,
): Promise<WifiCommandResult> {
  if (!isTauri()) {
    if (demoState.settings.safety_mode !== "destructive") throw new Error("deauth requires the global Safety Mode to be Destructive");
    if (!demoWifi.session.injectionProven) throw new Error("deauth requires a passing injection probe");
    return { stdout: "Demo deauth frames sent", stderr: "", exitCode: 0, jobId: "demo-wifi-deauth" };
  }
  return invoke<WifiCommandResult>("wifi_deauth", { projectId, bssid, client, count, broadcast, channel });
}

export async function wifiWps(
  projectId: string | null,
  bssid: string,
  channel: number,
  durationMs: number,
): Promise<WpsRunResult> {
  if (!isTauri()) {
    if (demoState.settings.safety_mode !== "destructive") throw new Error("WPS requires the global Safety Mode to be Destructive");
    const events = [
      { kind: "started", bssid, stage: "started", message: "WPS exchange started" },
      { kind: "result", bssid, stage: "result", message: "weak nonce generation reported by the exchange" },
      { kind: "finished", bssid, stage: "finished", message: "weak nonce generation reported by the exchange" },
    ];
    return {
      events,
      eventLines: events.map((event) => `CRUCIBLE:${JSON.stringify(event)}`),
      status: "vulnerable",
      detail: "weak nonce generation reported by the exchange",
      jobId: "demo-wifi-wps",
    };
  }
  return invoke<WpsRunResult>("wifi_wps", { projectId, bssid, channel, durationMs });
}

export async function wifiMac(mac: string): Promise<WifiSessionView> {
  if (!isTauri()) return cloneSession(demoWifi.session);
  return invoke<WifiSessionView>("wifi_mac", { mac });
}

export async function wifiStop(): Promise<WifiSessionView> {
  if (!isTauri()) {
    demoWifi.session = {
      ...demoWifi.session,
      active: false,
      shared: false,
      phase: "host",
      adapter: null,
      monitor: false,
      monitorAvailable: false,
      channel: null,
      injectionProven: false,
      namespaceExists: false,
      stale: false,
    };
    return cloneSession(demoWifi.session);
  }
  return invoke<WifiSessionView>("wifi_stop");
}

export async function wifiRecover(): Promise<WifiSessionView> {
  if (!isTauri()) {
    demoWifi.session = { ...demoWifi.session, active: false, phase: "host", stale: false, recovered: false };
    return cloneSession(demoWifi.session);
  }
  return invoke<WifiSessionView>("wifi_recover");
}

export async function handshakeImport(
  projectId: string | null,
  path: string,
  bssid: string | null,
  ssid: string | null,
): Promise<HandshakeRecord> {
  if (!isTauri()) {
    const now = Date.now();
    const record: HandshakeRecord = {
      id: `hs-demo-${now.toString(36)}`,
      projectId: projectId ?? "scratch",
      name: path.split("/").pop() || "Imported handshake",
      bssid,
      ssid,
      channel: null,
      kind: path.endsWith(".22000") ? "hc22000" : "pcap",
      hashType: path.endsWith(".22000") ? "wpa-pmkid" : "wpa-handshake",
      source: "import",
      path,
      sha256: "0".repeat(64),
      sizeBytes: 1024,
      status: "verified",
      verifyDetail: "Demo import",
      cracked: false,
      passphrase: null,
      crackStatus: "idle",
      crackTool: null,
      crackMessage: null,
      createdAt: now,
      updatedAt: now,
      crackedAt: null,
    };
    demoWifi.handshakes.unshift(record);
    return { ...record };
  }
  return invoke<HandshakeRecord>("handshake_import", { projectId, path, bssid, ssid });
}

export async function handshakeList(projectId?: string): Promise<HandshakeRecord[]> {
  if (!isTauri()) {
    return demoWifi.handshakes
      .filter((record) => !projectId || record.projectId === projectId)
      .map((record) => ({ ...record }));
  }
  return invoke<HandshakeRecord[]>("handshake_list", { projectId });
}

export async function handshakeVerify(handshakeId: string): Promise<HandshakeRecord> {
  if (!isTauri()) {
    const record = demoWifi.handshakes.find((item) => item.id === handshakeId);
    if (!record) throw new Error("unknown handshake");
    record.status = "verified";
    record.verifyDetail = "Demo verify";
    record.updatedAt = Date.now();
    return { ...record };
  }
  return invoke<HandshakeRecord>("handshake_verify", { handshakeId });
}

export async function handshakeRename(handshakeId: string, name: string): Promise<HandshakeRecord> {
  if (!isTauri()) {
    const record = demoWifi.handshakes.find((item) => item.id === handshakeId);
    if (!record) throw new Error("unknown handshake");
    record.name = name;
    record.updatedAt = Date.now();
    return { ...record };
  }
  return invoke<HandshakeRecord>("handshake_rename", { handshakeId, name });
}

export async function handshakeExport(handshakeId: string, destination: string): Promise<string> {
  if (!isTauri()) return destination;
  return invoke<string>("handshake_export", { handshakeId, destination });
}

export async function handshakeDelete(handshakeId: string): Promise<void> {
  if (!isTauri()) {
    const index = demoWifi.handshakes.findIndex((item) => item.id === handshakeId);
    if (index >= 0) demoWifi.handshakes.splice(index, 1);
    return;
  }
  await invoke("handshake_delete", { handshakeId });
}

export async function wordlistList(): Promise<WordlistRecord[]> {
  if (!isTauri()) return demoWifi.wordlists.map((item) => ({ ...item }));
  return invoke<WordlistRecord[]>("wordlist_list");
}

export async function wordlistImport(path: string, name: string): Promise<WordlistRecord> {
  if (!isTauri()) {
    const record: WordlistRecord = {
      id: `wl-demo-${Date.now().toString(36)}`,
      name,
      path,
      source: "import",
      sha256: "0".repeat(64),
      sizeBytes: 128,
      lineCount: 8,
      createdAt: Date.now(),
    };
    demoWifi.wordlists.unshift(record);
    return { ...record };
  }
  return invoke<WordlistRecord>("wordlist_import", { path, name });
}

export async function wordlistGenerate(name: string, seeds: string[], digits: boolean): Promise<WordlistRecord> {
  if (!isTauri()) {
    const lines = Math.max(1, seeds.length * (digits ? 10003 : 3));
    const record: WordlistRecord = {
      id: `wl-demo-${Date.now().toString(36)}`,
      name,
      path: `/tmp/crucible-demo-${name}.txt`,
      source: "generated",
      sha256: "0".repeat(64),
      sizeBytes: lines * 8,
      lineCount: lines,
      createdAt: Date.now(),
    };
    demoWifi.wordlists.unshift(record);
    return { ...record };
  }
  return invoke<WordlistRecord>("wordlist_generate", { name, seeds, digits });
}

export async function wordlistPreview(wordlistId: string, limit = 50): Promise<WordlistPreview> {
  if (!isTauri()) return { id: wordlistId, lines: ["demo", "demo0000", "DEMO"], truncated: false };
  return invoke<WordlistPreview>("wordlist_preview", { wordlistId, limit });
}

export async function wordlistDelete(wordlistId: string): Promise<void> {
  if (!isTauri()) {
    const index = demoWifi.wordlists.findIndex((item) => item.id === wordlistId);
    if (index >= 0) demoWifi.wordlists.splice(index, 1);
    return;
  }
  await invoke("wordlist_delete", { wordlistId });
}

export async function crackStart(
  handshakeId: string,
  wordlistId: string,
  tool: string,
): Promise<CrackResult> {
  if (!isTauri()) {
    const handshake = demoWifi.handshakes.find((item) => item.id === handshakeId);
    if (!handshake) throw new Error("unknown handshake");
    const now = Date.now();
    const found = handshake.hashType === "wpa-handshake";
    if (found) {
      handshake.cracked = true;
      handshake.passphrase = "demo-lab-passphrase";
      handshake.crackedAt = now;
    }
    handshake.crackStatus = found ? "found" : "exhausted";
    handshake.crackTool = tool;
    handshake.crackMessage = found ? "key recovered from the wordlist" : "wordlist exhausted without a match";
    handshake.updatedAt = now;
    const run: CrackRunRecord = {
      id: `crack-demo-${now.toString(36)}`,
      handshakeId,
      wordlistId,
      tool,
      hashType: handshake.hashType,
      status: handshake.crackStatus,
      message: handshake.crackMessage,
      startedAt: now,
      finishedAt: now + 1,
    };
    demoWifi.crackRuns.unshift(run);
    return { handshake: { ...handshake }, run };
  }
  return invoke<CrackResult>("crack_start", { handshakeId, wordlistId, tool });
}

export async function crackCancel(): Promise<void> {
  if (!isTauri()) return;
  await invoke("crack_cancel");
}

export async function crackRuns(handshakeId: string): Promise<CrackRunRecord[]> {
  if (!isTauri()) return demoWifi.crackRuns.filter((run) => run.handshakeId === handshakeId);
  return invoke<CrackRunRecord[]>("crack_runs", { handshakeId });
}

export type MsfPreset = {
  id: string;
  name: string;
  category: string;
  description: string;
  commands: string[];
  references: string[];
};

export type MsfModule = {
  path: string;
  disclosure: string;
  rank: string;
  name: string;
};

export type MsfModulesView = {
  category: string;
  modules: MsfModule[];
};

export type MsfSession = {
  id: number;
  name: string;
  kind: string;
  information: string;
  connection: string;
};

export type MsfModuleRecord = {
  id: string;
  name: string;
  kind: string;
  relativePath: string;
  path: string;
  sha256: string;
  sourcePath: string;
  installedAt: number;
};

export type MsfModuleInstallResult = {
  modules: MsfModuleRecord[];
  warning: string;
};

export type MsfvenomPayloadOption = {
  id: string;
  label: string;
  needsHost: boolean;
};

export type MsfvenomFormatOption = {
  id: string;
  extension: string;
};

export type MsfvenomOptions = {
  payloads: MsfvenomPayloadOption[];
  formats: MsfvenomFormatOption[];
};

export type MsfvenomRequest = {
  payload: string;
  format: string;
  lhost?: string | null;
  lport: number;
};

export type MsfvenomPlan = {
  payload: string;
  format: string;
  lhost: string | null;
  lport: number;
  args: string[];
  outputPath: string;
  timeoutMs: number;
};

export type MsfPayloadRecord = {
  id: string;
  projectId: string;
  jobId: string;
  payload: string;
  format: string;
  lhost: string | null;
  lport: number;
  path: string;
  sha256: string | null;
  sizeBytes: number | null;
  status: "running" | "verified" | "failed";
  createdAt: number;
  verifiedAt: number | null;
};

export type MsfLabStep = {
  title: string;
  instruction: string;
  commands: string[];
  expected: string;
};

export type MsfLabExercise = {
  id: string;
  title: string;
  difficulty: string;
  objective: string;
  targetLabel: string;
  steps: MsfLabStep[];
  resetNote: string;
  references: string[];
};

export type MsfLabSession = {
  id: string;
  projectId: string;
  exerciseId: string;
  runId: string;
  targetHost: string;
  targetPort: number;
  status: string;
  transcript: string;
  code: MsfLabStep[];
  createdAt: number;
  updatedAt: number;
  resetAt: number | null;
};

export async function msfPresets(): Promise<MsfPreset[]> {
  if (!isTauri()) return (await import("./msf-demo")).msfPresets();
  return invoke<MsfPreset[]>("msf_presets");
}

export async function msfModules(category: "exploits" | "auxiliary"): Promise<MsfModulesView> {
  if (!isTauri()) return (await import("./msf-demo")).msfModules(category);
  return invoke<MsfModulesView>("msf_modules", { category });
}

export async function msfSessions(): Promise<MsfSession[]> {
  if (!isTauri()) return (await import("./msf-demo")).msfSessions();
  return invoke<MsfSession[]>("msf_sessions");
}

export async function msfModuleInstall(
  sourcePath: string,
  kind?: string | null,
): Promise<MsfModuleInstallResult> {
  if (!isTauri()) return (await import("./msf-demo")).msfModuleInstall(sourcePath, kind);
  return invoke<MsfModuleInstallResult>("msf_module_install", { sourcePath, kind });
}

export async function msfModuleList(): Promise<MsfModuleRecord[]> {
  if (!isTauri()) return (await import("./msf-demo")).msfModuleList();
  return invoke<MsfModuleRecord[]>("msf_module_list", { limit: 100 });
}

export async function msfModuleRemove(id: string): Promise<void> {
  if (!isTauri()) return (await import("./msf-demo")).msfModuleRemove(id);
  await invoke("msf_module_remove", { id });
}

export async function msfvenomOptions(): Promise<MsfvenomOptions> {
  if (!isTauri()) return (await import("./msf-demo")).msfvenomOptions();
  return invoke<MsfvenomOptions>("msfvenom_options");
}

export async function msfvenomPlan(request: MsfvenomRequest): Promise<MsfvenomPlan> {
  if (!isTauri()) return (await import("./msf-demo")).msfvenomPlan(request);
  return invoke<MsfvenomPlan>("msfvenom_plan", { request });
}

export async function msfvenomRun(
  request: MsfvenomRequest,
  projectId?: string,
): Promise<MsfPayloadRecord> {
  if (!isTauri()) return (await import("./msf-demo")).msfvenomRun(request, projectId);
  return invoke<MsfPayloadRecord>("msfvenom_run", { request, projectId });
}

export async function msfvenomVerify(payloadId: string): Promise<MsfPayloadRecord> {
  if (!isTauri()) return (await import("./msf-demo")).msfvenomVerify(payloadId);
  return invoke<MsfPayloadRecord>("msfvenom_verify", { payloadId });
}

export async function msfvenomPayloads(projectId?: string, limit = 50): Promise<MsfPayloadRecord[]> {
  if (!isTauri()) return (await import("./msf-demo")).msfvenomPayloads(projectId, limit);
  return invoke<MsfPayloadRecord[]>("msfvenom_payloads", { projectId, limit });
}

export async function msfLabExercises(): Promise<MsfLabExercise[]> {
  if (!isTauri()) return (await import("./msf-demo")).msfLabExercises();
  return invoke<MsfLabExercise[]>("msf_lab_exercises");
}

export async function msfLabStart(
  exerciseId: string,
  projectId?: string,
  targetHost?: string | null,
  targetPort?: number | null,
): Promise<MsfLabSession> {
  if (!isTauri()) {
    return (await import("./msf-demo")).msfLabStart(exerciseId, projectId, targetHost, targetPort);
  }
  return invoke<MsfLabSession>("msf_lab_start", {
    exerciseId,
    projectId,
    targetHost: targetHost ?? null,
    targetPort: targetPort ?? null,
  });
}

export async function msfLabSessions(projectId?: string, limit = 50): Promise<MsfLabSession[]> {
  if (!isTauri()) return (await import("./msf-demo")).msfLabSessions(projectId, limit);
  return invoke<MsfLabSession[]>("msf_lab_sessions", { projectId, limit });
}

export async function msfLabSaveTranscript(sessionId: string, transcript: string): Promise<MsfLabSession> {
  if (!isTauri()) return (await import("./msf-demo")).msfLabSaveTranscript(sessionId, transcript);
  return invoke<MsfLabSession>("msf_lab_save_transcript", { sessionId, transcript });
}

export async function msfLabReset(sessionId: string): Promise<MsfLabSession> {
  if (!isTauri()) return (await import("./msf-demo")).msfLabReset(sessionId);
  return invoke<MsfLabSession>("msf_lab_reset", { sessionId });
}

export async function msfLabReplay(sessionId: string): Promise<MsfLabSession> {
  if (!isTauri()) return (await import("./msf-demo")).msfLabReplay(sessionId);
  return invoke<MsfLabSession>("msf_lab_replay", { sessionId });
}

export type LabHostInfo = {
  arch: string;
  cpus: number;
  memoryMb: number;
  cpuBudget: number;
  memoryBudgetMb: number;
  podmanVersion: string | null;
  podmanAvailable: boolean;
};

export type LabCatalogEntry = {
  id: string;
  source: string;
  version: string | null;
  userSuppliedMedia: boolean;
  licenseNotice: string | null;
  title: string;
  conceptId: string;
  track: string;
  tier: string;
  catalogTier: number;
  difficulty: string;
  effort: string;
  timeMinutes: number;
  recommended: boolean;
  prerequisites: string[];
  cves: string[];
  cvss: number | null;
  kev: boolean;
  category: string;
  summary: string;
  destructive: string;
  crashExpected: boolean;
  warning: string | null;
  targetKind: string;
  runtimeState: string;
  runtimeNote: string;
};

export type LabPathView = {
  id: string;
  name: string;
  track: string;
  description: string;
  labs: string[];
};

export type LabCatalogView = {
  host: LabHostInfo;
  labs: LabCatalogEntry[];
  paths: LabPathView[];
};

export type LabImagePlan = {
  labId: string;
  variant: string;
  kind: string;
  reference: string | null;
  digest: string | null;
  local: boolean;
  approved: boolean;
  baseReference: string | null;
  baseDigest: string | null;
  baseLocal: boolean;
  built: boolean;
  canPull: boolean;
  canStart: boolean;
  note: string;
};

export type LabImagePlans = {
  vulnerable: LabImagePlan;
  patched: LabImagePlan;
  attacker: LabImagePlan;
};

export type LabHealthSpec = {
  type: string;
  path: string;
  expectStatus: number;
  timeoutSec: number;
};

export type LabTargetSpec = {
  type: string;
  runtime: string;
  arch: string[];
  kind: string;
  image: string | null;
  patchedImage: string | null;
  patchedRecipe: string | null;
  baseImage: string | null;
  patchedBaseImage: string | null;
  containerfile: string;
  buildArgs: Record<string, string> | null;
  patchedBuildArgs: Record<string, string> | null;
  containerPort: number;
  health: LabHealthSpec;
  shell: string[];
};

export type LabManifest = {
  schema: string;
  id: string;
  title: string;
  conceptId: string;
  track: string;
  tier: string;
  catalogTier: number;
  difficulty: string;
  effort: string;
  timeMinutes: number;
  recommended: boolean;
  prerequisites: string[];
  cves: string[];
  cvss: number | null;
  kev: boolean;
  category: string;
  summary: string;
  destructive: string;
  crashExpected: boolean;
  warning: string | null;
  blastRadius: string;
  licensePolicy: string;
  licenses: {
    target: string;
    exploit: string;
    redistributable: boolean;
    notes: string;
  };
  requires: {
    userSuppliedMedia: boolean;
    licenseNotice: string | null;
  };
  tests: string[];
  target: LabTargetSpec;
  network: {
    internal: boolean;
    egress: string;
    publish: string;
    dns: boolean;
    subnetPool: string;
  };
  limits: {
    cpus: number;
    minCpus: number;
    memoryMb: number;
    minMemoryMb: number;
    memorySwapMb: number;
    pids: number;
    nofile: number;
    diskMb: number;
    runtimeMaxSec: number;
    stopTimeoutSec: number;
  };
  attacker: {
    image: string;
    command: string[];
    cpus: number;
    memoryMb: number;
    pids: number;
    timeoutSec: number;
  };
  reset: {
    strategy: string;
    wipeVolumes: boolean;
    verify: string[];
  };
  content: {
    briefing: string;
    walkthrough: string;
    exploit: string;
    patch: string;
    detect: string;
    expected: string;
  };
};

export type LabExpected = {
  vulnerable: { marker: string; maxAttempts: number; timeoutSec: number };
  patched: { markerAbsent: boolean; targetHealthy: boolean };
  reset: { portsClosed: boolean; containersGone: boolean; networkGone: boolean; volumesGone: boolean };
  limits: { memoryMb: number; pids: number; hostLoadMax: number };
};

export type LabDetailFile = {
  name: string;
  content: string;
};

export type LabDetailView = {
  entry: LabCatalogEntry;
  manifest: LabManifest;
  expected: LabExpected;
  readme: string;
  patch: string;
  detect: string;
  exploit: string;
  containerfile: string;
  images: LabImagePlans;
  source: string;
  version: string | null;
  author: string | null;
  signatureStatus: string | null;
  editable: boolean;
  userSuppliedMedia: boolean;
  licenseNotice: string | null;
  licenseAcknowledged: boolean;
  files: LabDetailFile[];
};

export type LabPackageRecord = {
  labId: string;
  version: string;
  title: string;
  author: string;
  license: string;
  packageSha256: string;
  signerPublicKey: string | null;
  signatureStatus: string;
  source: string;
  installedAt: number;
};

export type LabTrustedKeyRecord = {
  author: string;
  publicKey: string;
  pinnedAt: number;
};

export type LabSigningIdentity = {
  publicKey: string;
  fingerprint: string;
};

export type LabPackageManifest = {
  schema: string;
  version: string;
  title: string;
  author: string;
  license: string;
  minAppVersion: string;
  runtime: string;
  labs: { id: string; version: string; title: string }[];
  signerPublicKey: string | null;
};

export type LabPackageLabView = {
  id: string;
  version: string;
  title: string;
  conceptId: string;
  track: string;
  tier: string;
  destructive: string;
  userSuppliedMedia: boolean;
};

export type LabPackagePreview = {
  path: string;
  sha256: string;
  sizeBytes: number;
  manifest: LabPackageManifest;
  labs: LabPackageLabView[];
  files: string[];
  signatureStatus: string;
  signerPublicKey: string | null;
  signerFingerprint: string | null;
  keyPinned: boolean;
};

export type LabPackageInstallResult = {
  installed: LabPackageRecord[];
  signatureStatus: string;
  message: string;
};

export type LabPackageExportResult = {
  path: string;
  sha256: string;
  sizeBytes: number;
  signed: boolean;
  signerPublicKey: string | null;
  signerFingerprint: string | null;
  manifest: LabPackageManifest;
};

export type LabProgress = {
  briefing: boolean;
  targetStarted: boolean;
  exploitRun: boolean;
  patchedControl: boolean;
  reset: boolean;
  isolationChecked: boolean;
};

export type LabRuntimeLimits = {
  cpus: number;
  memoryMb: number;
  pids: number;
  nofile: number;
  diskMb: number;
  runtimeMaxSec: number;
  stopTimeoutSec: number;
};

export type LabSessionView = {
  id: string;
  projectId: string;
  labId: string;
  variant: string;
  runId: string;
  status: string;
  result: string;
  networkName: string;
  containerName: string;
  nftTable: string;
  imageRef: string;
  subnet: string;
  targetIp: string;
  targetHost: string;
  targetPort: number;
  limits: LabRuntimeLimits;
  transcript: string;
  progress: LabProgress;
  resultDetail: string;
  createdAt: number;
  updatedAt: number;
  resetAt: number | null;
  replayedFrom: string | null;
};

export type LabIsolationReport = {
  sessionId: string;
  gatewayBlocked: boolean;
  publicBlocked: boolean;
  metadataBlocked: boolean;
  dnsBlocked: boolean;
  capsDropped: boolean;
  noHostMounts: boolean;
  noPodmanSocket: boolean;
  noPrivileged: boolean;
  noHostNetwork: boolean;
  loopbackPublished: boolean;
  memoryLimited: boolean;
  pidsLimited: boolean;
  passed: boolean;
  detail: string;
};

export type LabOrphanReport = {
  containersRemoved: number;
  networksRemoved: number;
  volumesRemoved: number;
  sessionsMarked: number;
  detail: string;
};

export async function labCatalog(): Promise<LabCatalogView> {
  if (!isTauri()) return (await import("./lab-demo")).labCatalog();
  return invoke<LabCatalogView>("lab_catalog");
}

export async function labDetail(labId: string): Promise<LabDetailView> {
  if (!isTauri()) return (await import("./lab-demo")).labDetail(labId);
  return invoke<LabDetailView>("lab_detail", { labId });
}

export async function labImagePull(
  labId: string,
  variant: string,
  digest: string,
  confirmed: boolean,
): Promise<LabImagePlan> {
  if (!isTauri()) return (await import("./lab-demo")).labImagePull(labId, variant, digest, confirmed);
  return invoke<LabImagePlan>("lab_image_pull", { labId, variant, digest, confirmed });
}

export async function labStart(
  labId: string,
  projectId?: string,
  variant = "vulnerable",
  cpus?: number | null,
  memoryMb?: number | null,
): Promise<LabSessionView> {
  if (!isTauri()) return (await import("./lab-demo")).labStart(labId, projectId, variant);
  return invoke<LabSessionView>("lab_start", {
    labId,
    projectId: projectId ?? null,
    variant,
    cpus: cpus ?? null,
    memoryMb: memoryMb ?? null,
  });
}

export async function labSessions(projectId?: string, limit = 50): Promise<LabSessionView[]> {
  if (!isTauri()) return (await import("./lab-demo")).labSessions(projectId, limit);
  return invoke<LabSessionView[]>("lab_sessions", { projectId, limit });
}

export async function labStop(sessionId: string): Promise<LabSessionView> {
  if (!isTauri()) return (await import("./lab-demo")).labStop(sessionId);
  return invoke<LabSessionView>("lab_stop", { sessionId });
}

export async function labRestart(sessionId: string): Promise<LabSessionView> {
  if (!isTauri()) return (await import("./lab-demo")).labRestart(sessionId);
  return invoke<LabSessionView>("lab_restart", { sessionId });
}

export async function labReset(sessionId: string): Promise<LabSessionView> {
  if (!isTauri()) return (await import("./lab-demo")).labReset(sessionId);
  return invoke<LabSessionView>("lab_reset", { sessionId });
}

export async function labReplay(sessionId: string): Promise<LabSessionView> {
  if (!isTauri()) return (await import("./lab-demo")).labReplay(sessionId);
  return invoke<LabSessionView>("lab_replay", { sessionId });
}

export async function labRunExploit(sessionId: string): Promise<LabSessionView> {
  if (!isTauri()) return (await import("./lab-demo")).labRunExploit(sessionId);
  return invoke<LabSessionView>("lab_run_exploit", { sessionId });
}

export async function labProbeIsolation(sessionId: string): Promise<LabIsolationReport> {
  if (!isTauri()) return (await import("./lab-demo")).labProbeIsolation(sessionId);
  return invoke<LabIsolationReport>("lab_probe_isolation", { sessionId });
}

export async function labCleanup(): Promise<LabOrphanReport> {
  if (!isTauri()) return (await import("./lab-demo")).labCleanup();
  return invoke<LabOrphanReport>("lab_cleanup");
}

export async function labSaveTranscript(sessionId: string, transcript: string): Promise<LabSessionView> {
  if (!isTauri()) return (await import("./lab-demo")).labSaveTranscript(sessionId, transcript);
  return invoke<LabSessionView>("lab_save_transcript", { sessionId, transcript });
}

export async function labMarkProgress(sessionId: string, step: string): Promise<LabSessionView> {
  if (!isTauri()) return (await import("./lab-demo")).labMarkProgress(sessionId, step);
  return invoke<LabSessionView>("lab_mark_progress", { sessionId, step });
}

export async function labAcknowledgeMedia(labId: string): Promise<LabDetailView> {
  if (!isTauri()) return (await import("./lab-demo")).labAcknowledgeMedia(labId);
  return invoke<LabDetailView>("lab_acknowledge_media", { labId });
}

export async function labPackages(): Promise<LabPackageRecord[]> {
  if (!isTauri()) return (await import("./lab-demo")).labPackages();
  return invoke<LabPackageRecord[]>("lab_packages");
}

export async function labTrustedKeys(): Promise<LabTrustedKeyRecord[]> {
  if (!isTauri()) return (await import("./lab-demo")).labTrustedKeys();
  return invoke<LabTrustedKeyRecord[]>("lab_trusted_keys");
}

export async function labSigningIdentity(): Promise<LabSigningIdentity> {
  if (!isTauri()) return (await import("./lab-demo")).labSigningIdentity();
  return invoke<LabSigningIdentity>("lab_signing_identity");
}

export async function labAuthorCreate(id: string, title: string, summary: string): Promise<LabPackageRecord> {
  if (!isTauri()) return (await import("./lab-demo")).labAuthorCreate(id, title, summary);
  return invoke<LabPackageRecord>("lab_author_create", { id, title, summary });
}

export async function labAuthorSaveFile(
  labId: string,
  relativePath: string,
  content: string,
): Promise<void> {
  if (!isTauri()) {
    await (await import("./lab-demo")).labAuthorSaveFile(labId, relativePath, content);
    return;
  }
  await invoke("lab_author_save_file", { labId, relativePath, content });
}

export async function labExportPackage(
  labId: string,
  version: string,
  author: string,
  license: string,
  signed: boolean,
): Promise<LabPackageExportResult> {
  if (!isTauri()) return (await import("./lab-demo")).labExportPackage(labId, version, author, license, signed);
  return invoke<LabPackageExportResult>("lab_export_package", { labId, version, author, license, signed });
}

export async function labPackagePreview(path: string): Promise<LabPackagePreview> {
  if (!isTauri()) return (await import("./lab-demo")).labPackagePreview(path);
  return invoke<LabPackagePreview>("lab_package_preview", { path });
}

export async function labPackageImport(
  path: string,
  selectedLabs: string[],
  trustUnsigned: boolean,
  pinSigner: boolean,
): Promise<LabPackageInstallResult> {
  if (!isTauri()) {
    return (await import("./lab-demo")).labPackageImport(path, selectedLabs, trustUnsigned, pinSigner);
  }
  return invoke<LabPackageInstallResult>("lab_package_import", {
    path,
    selectedLabs,
    trustUnsigned,
    pinSigner,
  });
}

export async function labPackageRemove(labId: string, version: string): Promise<void> {
  if (!isTauri()) {
    await (await import("./lab-demo")).labPackageRemove(labId, version);
    return;
  }
  await invoke("lab_package_remove", { labId, version });
}
