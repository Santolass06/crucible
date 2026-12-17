import { lazy, Suspense, useRef, useState } from "react";
import { BrandLockup, BrandMark } from "./components/Brand";
import type { CommandAction } from "./components/CommandPalette";
import { ErrorBanner } from "./components/ErrorBanner";
import { ErrorBoundary } from "./components/ErrorBoundary";
import { Icon } from "./components/Icon";
import { DESTINATIONS, type Destination } from "./components/navigation";
import { ProjectSwitcher } from "./components/ProjectSwitcher";
import { SafetyBadge } from "./components/SafetyBadge";
import {
  SAFETY_DESCRIPTIONS,
  SAFETY_ICONS,
  SAFETY_LABELS,
  SAFETY_MODES,
  SAFETY_TONES,
} from "./components/safety";
import { TermsGate } from "./components/TermsGate";
import { searchHitActions } from "./features/search/actions";
import { useHomeAudit } from "./features/audit/useHomeAudit";
import { useGeomac } from "./features/geomac/useGeomac";
import { useArsenalTemplates } from "./features/arsenal/useArsenalTemplates";
import { useBle } from "./features/ble/useBle";
import { useCameradar } from "./features/cameradar/useCameradar";
import { useHydra } from "./features/hydra/useHydra";
import { useLab } from "./features/lab/useLab";
import { useMetasploit, type MsfProfile } from "./features/msf/useMetasploit";
import { useReports } from "./features/reports/useReports";
import { useWifi } from "./features/wifi/useWifi";
import { HomePage } from "./pages/HomePage";
import { LocalNetworkPage } from "./pages/LocalNetworkPage";
import { NucleiPage } from "./pages/NucleiPage";
import { HydraPage } from "./pages/HydraPage";
import { CameradarPage } from "./pages/CameradarPage";
import { ReportsPage } from "./pages/ReportsPage";
import { WifiPage } from "./pages/WifiPage";
import { ArsenalPage } from "./pages/ArsenalPage";
import { NmapPage } from "./pages/NmapPage";
import { ProjectsPage } from "./pages/ProjectsPage";
import type { SafetyMode } from "./features/safety/model";
import { useAppShell, useJobEvents } from "./platform/effects";
import {
  acceptTerms,
  appInfo as loadAppInfo,
  arsenalImport,
  arsenalList,
  arsenalSearch,
  cancelJob,
  createProject,
  cvePack as loadCvePack,
  cveRun,
  cveRuns as loadCveRuns,
  doctor as loadDoctor,
  exportJob,
  getSettings,
  jobOutput,
  jobStdout,
  lanDiscover,
  listJobs,
  listProjects,
  nmapPlan,
  nmapProfiles as loadNmapProfiles,
  nucleiParseJsonl,
  nucleiPlan,
  runJob,
  search,
  searchReindex,
  wifiRecover,
  setActiveProject,
  setBlePrivacyLevel,
  setLabPackagePolicy,
  setSafetyMode,
  type Adapter,
  type BlePrivacyLevel,
  type AppInfo,
  type ArsenalEntry,
  type CvePackView,
  type CveRunRecord,
  type DoctorReport,
  type ExploitSearchHit,
  type NucleiFinding,
  type JobRecord,
  type JobStatus,
  type LanReport,
  type NmapProfile,
  type Project,
  type SearchHit,
  type Settings,
  type ToolReport,
} from "./platform/api";
import "./App.css";

const THEME_KEY = "crucible.theme";

function describeError(error: unknown): string {
  return error instanceof Error ? error.message : String(error);
}

function readStoredTheme(): "dark" | "light" | null {
  try {
    const value = window.localStorage.getItem(THEME_KEY);
    return value === "dark" || value === "light" ? value : null;
  } catch (error) {
    console.warn("Theme preference could not be read.", error);
    return null;
  }
}

function storeTheme(theme: "dark" | "light") {
  try {
    window.localStorage.setItem(THEME_KEY, theme);
  } catch (error) {
    console.warn("Theme preference could not be stored.", error);
  }
}

const MAX_JOB_LINES = 2_000;

const TerminalPage = lazy(() =>
  import("./pages/TerminalPage").then((module) => ({ default: module.TerminalPage })),
);

const MetasploitPage = lazy(() =>
  import("./pages/MetasploitPage").then((module) => ({ default: module.MetasploitPage })),
);

const LabPage = lazy(() =>
  import("./pages/LabPage").then((module) => ({ default: module.LabPage })),
);

const BlePage = lazy(() =>
  import("./pages/BlePage").then((module) => ({ default: module.BlePage })),
);

const GeomacPage = lazy(() =>
  import("./pages/GeomacPage").then((module) => ({ default: module.GeomacPage })),
);

const ToolboxPage = lazy(() =>
  import("./pages/ToolboxPage").then((module) => ({ default: module.ToolboxPage })),
);

const SettingsPage = lazy(() =>
  import("./pages/SettingsPage").then((module) => ({ default: module.SettingsPage })),
);

const CvePage = lazy(() =>
  import("./pages/CvePage").then((module) => ({ default: module.CvePage })),
);

const HomeAuditPage = lazy(() =>
  import("./pages/HomeAuditPage").then((module) => ({ default: module.HomeAuditPage })),
);

const CommandPalette = lazy(() =>
  import("./components/CommandPalette").then((module) => ({ default: module.CommandPalette })),
);

const SCRATCH_PROJECT: Project = {
  id: "scratch",
  name: "Scratch",
  scope: "",
  createdAt: 0,
  updatedAt: 0,
};

function parseJobLog(text: string): string[] {
  const lines: string[] = [];
  for (const raw of text.split("\n")) {
    if (!raw.trim()) continue;
    try {
      const event = JSON.parse(raw) as { event?: string; stdout?: string | null; stderr?: string | null };
      if (event.event === "stdout" && typeof event.stdout === "string") lines.push(event.stdout);
      if (event.event === "stderr" && typeof event.stderr === "string") lines.push(`stderr: ${event.stderr}`);
    } catch {
      lines.push(raw);
    }
  }
  return lines.slice(-MAX_JOB_LINES);
}

function App() {
  const [destination, setDestination] = useState<Destination>("home");
  const [paletteOpen, setPaletteOpen] = useState(false);
  const [info, setInfo] = useState<AppInfo | null>(null);
  const [settings, setSettings] = useState<Settings | null>(null);
  const [tools, setTools] = useState<ToolReport[]>([]);
  const [adapters, setAdapters] = useState<Adapter[]>([]);
  const [report, setReport] = useState<DoctorReport | null>(null);
  const [theme, setTheme] = useState<"dark" | "light">("dark");
  const [booting, setBooting] = useState(true);
  const [bootError, setBootError] = useState("");
  const [loadError, setLoadError] = useState("");
  const [actionError, setActionError] = useState("");
  const [notice, setNotice] = useState("");
  const [refreshing, setRefreshing] = useState(false);
  const [safetySaving, setSafetySaving] = useState(false);
  const [blePrivacySaving, setBlePrivacySaving] = useState(false);
  const [labPackagePolicySaving, setLabPackagePolicySaving] = useState(false);
  const [accepting, setAccepting] = useState(false);
  const [termsError, setTermsError] = useState("");
  const [projects, setProjects] = useState<Project[]>([SCRATCH_PROJECT]);
  const [activeProjectId, setActiveProjectId] = useState("scratch");
  const [jobs, setJobs] = useState<JobRecord[]>([]);
  const [nmapProfiles, setNmapProfiles] = useState<NmapProfile[]>([]);
  const [lanReport, setLanReport] = useState<LanReport | null>(null);
  const [lanScanning, setLanScanning] = useState(false);
  const [lanError, setLanError] = useState("");
  const [nucleiFindings, setNucleiFindings] = useState<NucleiFinding[]>([]);
  const [activeJobTool, setActiveJobTool] = useState<"nmap" | "nuclei" | null>(null);
  const [arsenalResults, setArsenalResults] = useState<ExploitSearchHit[]>([]);
  const [arsenalEntries, setArsenalEntries] = useState<ArsenalEntry[]>([]);
  const [arsenalSearching, setArsenalSearching] = useState(false);
  const [arsenalError, setArsenalError] = useState("");
  const [arsenalNotice, setArsenalNotice] = useState("");
  const [cvePack, setCvePack] = useState<CvePackView | null>(null);
  const [cveRuns, setCveRuns] = useState<CveRunRecord[]>([]);
  const [cveLoading, setCveLoading] = useState(false);
  const [cveRunning, setCveRunning] = useState(false);
  const [cveError, setCveError] = useState("");
  const [cveNotice, setCveNotice] = useState("");
  const [toolboxView, setToolboxView] = useState<
    | "overview"
    | "terminal"
    | "nmap"
    | "lan"
    | "nuclei"
    | "arsenal"
    | "cve"
    | "audit"
    | "wifi"
    | "hydra"
    | "cameradar"
    | "reports"
    | "msf"
    | "ble"
    | "geomac"
  >("overview");
  const [msfProfile, setMsfProfile] = useState<MsfProfile>("normal");
  const audit = useHomeAudit();
  const wifi = useWifi(() => {
    void refreshJobs();
  });
  const arsenalTemplates = useArsenalTemplates(() => {
    void refreshJobs();
  });
  const hydra = useHydra(() => {
    void refreshJobs();
  });
  const cameradar = useCameradar(() => {
    void refreshJobs();
  });
  const reports = useReports();
  const msf = useMetasploit(() => {
    void refreshJobs();
  });
  const lab = useLab();
  const ble = useBle();
  const geomac = useGeomac();
  const [activeJobId, setActiveJobId] = useState<string | null>(null);
  const [jobLines, setJobLines] = useState<string[]>([]);
  const [jobStatus, setJobStatus] = useState<JobStatus | null>(null);
  const [jobError, setJobError] = useState("");
  const [jobNotice, setJobNotice] = useState("");
  const [searchHits, setSearchHits] = useState<SearchHit[]>([]);
  const [searching, setSearching] = useState(false);
  const paletteTriggerRef = useRef<HTMLButtonElement>(null);
  const mainRef = useRef<HTMLElement>(null);
  const cveRefreshSeqRef = useRef(0);
  const bootedRef = useRef(false);
  const refreshingRef = useRef(false);
  const jobLineBufferRef = useRef<string[]>([]);
  const jobFlushFrameRef = useRef<number | null>(null);

  async function hydrate() {
    setBooting(true);
    setBootError("");
    setLoadError("");
    setTermsError("");
    const [
      infoResult,
      settingsResult,
      doctorResult,
      projectsResult,
      jobsResult,
      profilesResult,
      arsenalResult,
      cvePackResult,
      cveRunsResult,
    ] = await Promise.allSettled([
      loadAppInfo(),
      getSettings(),
      loadDoctor(),
      listProjects(),
      listJobs(undefined, 50),
      loadNmapProfiles(),
      arsenalList(),
      loadCvePack(),
      loadCveRuns(50),
    ]);

    if (infoResult.status === "rejected") {
      setBootError(`app_info failed: ${describeError(infoResult.reason)}`);
      setBooting(false);
      return;
    }
    if (settingsResult.status === "rejected") {
      setBootError(`get_settings failed: ${describeError(settingsResult.reason)}`);
      setBooting(false);
      return;
    }

    setInfo(infoResult.value);
    setSettings(settingsResult.value);
    setTheme(readStoredTheme() ?? settingsResult.value.theme);

    const nextProjects =
      projectsResult.status === "fulfilled" && projectsResult.value.length > 0
        ? projectsResult.value
        : [SCRATCH_PROJECT];
    setProjects(nextProjects);
    const requestedProject = settingsResult.value.active_project_id;
    const activeProject =
      nextProjects.find((project) => project.id === requestedProject) ?? nextProjects[0] ?? SCRATCH_PROJECT;
    setActiveProjectId(activeProject.id);
    if (requestedProject && requestedProject !== activeProject.id) {
      void setActiveProject(activeProject.id).catch(() => undefined);
    }

    setJobs(jobsResult.status === "fulfilled" ? jobsResult.value : []);
    setNmapProfiles(profilesResult.status === "fulfilled" ? profilesResult.value : []);
    setArsenalEntries(arsenalResult.status === "fulfilled" ? arsenalResult.value : []);
    setCvePack(cvePackResult.status === "fulfilled" ? cvePackResult.value : null);
    setCveRuns(cveRunsResult.status === "fulfilled" ? cveRunsResult.value : []);
    setCveError(
      cvePackResult.status === "rejected"
        ? `CVE pack failed. ${describeError(cvePackResult.reason)}`
        : cveRunsResult.status === "rejected"
          ? `CVE history failed. ${describeError(cveRunsResult.reason)}`
          : "",
    );

    const failures: string[] = [];
    if (doctorResult.status === "fulfilled") {
      setTools(doctorResult.value.tools);
      setAdapters(doctorResult.value.adapters);
      setReport(doctorResult.value);
      if (doctorResult.value.stale_netns && doctorResult.value.helper) {
        void wifiRecover()
          .then(() => {
            void refreshReadings();
          })
          .catch(() => undefined);
      }
    } else {
      setTools([]);
      setAdapters([]);
      setReport(null);
      failures.push(`doctor: ${describeError(doctorResult.reason)}`);
    }
    if (projectsResult.status === "rejected") {
      failures.push(`list_projects: ${describeError(projectsResult.reason)}`);
    }
    if (jobsResult.status === "rejected") {
      failures.push(`list_jobs: ${describeError(jobsResult.reason)}`);
    }
    if (profilesResult.status === "rejected") {
      failures.push(`nmap_profiles: ${describeError(profilesResult.reason)}`);
    }
    if (arsenalResult.status === "rejected") {
      failures.push(`arsenal_list: ${describeError(arsenalResult.reason)}`);
    }
    if (cvePackResult.status === "rejected") {
      failures.push(`cve_pack: ${describeError(cvePackResult.reason)}`);
    }
    if (cveRunsResult.status === "rejected") {
      failures.push(`cve_runs: ${describeError(cveRunsResult.reason)}`);
    }
    setLoadError(failures.join(" · "));
    if (doctorResult.status === "fulfilled") {
      void searchReindex().catch(() => undefined);
    }
    setBooting(false);
  }

  async function refreshReadings() {
    if (refreshingRef.current) return;
    refreshingRef.current = true;
    setRefreshing(true);
    setActionError("");
    setLoadError("");
    try {
      const report = await loadDoctor();
      setTools(report.tools);
      setAdapters(report.adapters);
      setReport(report);
      setNotice("Doctor refreshed. Toolchain, helper, adapters, and disk are current.");
      void refreshJobs();
      void searchReindex().catch(() => undefined);
    } catch (error) {
      setActionError(`Doctor refresh failed: ${describeError(error)}`);
    } finally {
      refreshingRef.current = false;
      setRefreshing(false);
    }
  }

  async function refreshJobs() {
    try {
      setJobs(await listJobs(undefined, 50));
    } catch (error) {
      setJobError(`Job history failed: ${describeError(error)}`);
    }
  }

  function flushJobLines() {
    if (jobFlushFrameRef.current !== null) {
      cancelAnimationFrame(jobFlushFrameRef.current);
      jobFlushFrameRef.current = null;
    }
    const buffered = jobLineBufferRef.current.splice(0);
    if (buffered.length === 0) return;
    setJobLines((current) => {
      const next = [...current, ...buffered];
      return next.length > MAX_JOB_LINES ? next.slice(-MAX_JOB_LINES) : next;
    });
  }

  function appendJobLine(line: string) {
    jobLineBufferRef.current.push(line);
    if (jobLineBufferRef.current.length >= MAX_JOB_LINES) {
      flushJobLines();
      return;
    }
    if (jobFlushFrameRef.current !== null) return;
    jobFlushFrameRef.current = window.requestAnimationFrame(() => {
      jobFlushFrameRef.current = null;
      flushJobLines();
    });
  }

  async function handleSelectProject(projectId: string) {
    setActiveProjectId(projectId);
    setSettings((current) => (current ? { ...current, active_project_id: projectId } : current));
    try {
      setSettings(await setActiveProject(projectId));
      if (destination === "lab") void lab.open(projectId);
      if (toolboxView === "ble") void ble.open(projectId);
      if (toolboxView === "geomac") void geomac.open(projectId);
      setNotice(`Project switched to ${projects.find((project) => project.id === projectId)?.name ?? projectId}.`);
    } catch (error) {
      setActionError(`Project was not saved. ${describeError(error)}`);
    }
  }

  async function handleCreateProject(name: string, scope: string) {
    setActionError("");
    try {
      const project = await createProject(name, scope);
      setProjects((current) => [...current, project]);
      await handleSelectProject(project.id);
      setNotice(`Project “${project.name}” created.`);
    } catch (error) {
      setActionError(`Project was not created. ${describeError(error)}`);
    }
  }

  async function handleRunNmap(profileId: string, target: string, extraArgs: string[]) {
    setJobError("");
    setJobNotice("");
    try {
      const plan = await nmapPlan(profileId, target, extraArgs);
      if (plan.rootRequired) {
        setJobError("This Nmap profile needs root and is not available in M1.");
        return;
      }
      const jobId = await runJob(
        { tool: "nmap", args: plan.args, timeout_ms: 900_000 },
        activeProjectId,
      );
      setActiveJobId(jobId);
      setActiveJobTool("nmap");
      jobLineBufferRef.current = [];
      flushJobLines();
      setJobLines([]);
      setJobStatus("running");
      setJobNotice(`Nmap ${profileId} started against ${target}.`);
      setToolboxView("nmap");
      setDestination("toolbox");
      resetScroll();
      void listJobs(undefined, 50)
        .then((list) => {
          setJobs(list);
          const record = list.find((job) => job.id === jobId);
          if (record && record.status !== "running") {
            setJobStatus(record.status);
            void jobOutput(jobId, MAX_JOB_LINES)
              .then((text) => setJobLines(parseJobLog(text)))
              .catch(() => undefined);
          }
        })
        .catch(() => undefined);
    } catch (error) {
      setJobError(`Nmap did not start. ${describeError(error)}`);
    }
  }

  async function handleRunNuclei(target: string, severities: string[]) {
    setJobError("");
    setJobNotice("");
    setNucleiFindings([]);
    try {
      const plan = await nucleiPlan(target, severities);
      const jobId = await runJob(
        { tool: "nuclei", args: plan.args, timeout_ms: 900_000 },
        activeProjectId,
      );
      setActiveJobId(jobId);
      setActiveJobTool("nuclei");
      jobLineBufferRef.current = [];
      flushJobLines();
      setJobLines([]);
      setJobStatus("running");
      setJobNotice(`Nuclei started against ${target}.`);
      setToolboxView("nuclei");
      setDestination("toolbox");
      resetScroll();
      void listJobs(undefined, 50)
        .then((list) => {
          setJobs(list);
          const record = list.find((job) => job.id === jobId);
          if (record && record.status !== "running") {
            setJobStatus(record.status);
            void jobStdout(jobId, 8 * 1024 * 1024)
              .then((text) => nucleiParseJsonl(text))
              .then((findings) => setNucleiFindings(findings.slice(0, 500)))
              .catch(() => undefined);
          }
        })
        .catch(() => undefined);
    } catch (error) {
      setJobError(`Nuclei did not start. ${describeError(error)}`);
    }
  }

  async function handleArsenalSearch(query: string) {
    setArsenalSearching(true);
    setArsenalError("");
    setArsenalNotice("");
    try {
      setArsenalResults(await arsenalSearch(query));
    } catch (error) {
      setArsenalError(`SearchSploit search failed. ${describeError(error)}`);
    } finally {
      setArsenalSearching(false);
    }
  }

  async function handleArsenalImport(hit: ExploitSearchHit) {
    setArsenalError("");
    setArsenalNotice("");
    try {
      const entry = await arsenalImport(hit);
      setArsenalEntries((current) =>
        current.some((existing) => existing.path === entry.path) ? current : [...current, entry],
      );
      setArsenalNotice(`“${entry.title}” imported into Arsenal.`);
    } catch (error) {
      setArsenalError(`Import failed. ${describeError(error)}`);
    }
  }

  async function handleCancelJob() {
    if (!activeJobId) return;
    setJobNotice("Cancellation requested.");
    try {
      await cancelJob(activeJobId);
      setJobStatus("cancelled");
      void refreshJobs();
    } catch (error) {
      setJobError(`Cancellation failed. ${describeError(error)}`);
      void refreshJobs();
    }
  }

  async function handleExportJob(format: "xml" | "text") {
    if (!activeJobId) {
      setJobError("There is no active job to export.");
      return;
    }
    try {
      const path = await exportJob(activeJobId, format);
      setJobNotice(`${format.toUpperCase()} exported to ${path}.`);
    } catch (error) {
      setJobError(`Export failed. ${describeError(error)}`);
    }
  }

  function handleOpenJob(jobId: string) {
    const job = jobs.find((candidate) => candidate.id === jobId);
    setActiveJobId(jobId);
    setActiveJobTool(job?.tool === "nuclei" ? "nuclei" : job ? "nmap" : null);
    jobLineBufferRef.current = [];
    flushJobLines();
    setJobStatus(job?.status ?? null);
    setJobLines([]);
    if (job?.tool === "nuclei") {
      void jobStdout(jobId, 8 * 1024 * 1024)
        .then((text) => nucleiParseJsonl(text))
        .then((findings) => setNucleiFindings(findings.slice(0, 500)))
        .catch(() => undefined);
    }
    setToolboxView("nmap");
    setDestination("toolbox");
    resetScroll();
    void jobOutput(jobId, MAX_JOB_LINES)
      .then((text) => setJobLines(parseJobLog(text)))
      .catch((error) => setJobError(`Job output failed: ${describeError(error)}`));
  }

  function resetScroll() {
    if (mainRef.current) mainRef.current.scrollTop = 0;
  }

  function closeModule() {
    setToolboxView("overview");
    resetScroll();
  }

  function handleOpenModule(
    module:
      | "terminal"
      | "nmap"
      | "lan"
      | "nuclei"
      | "arsenal"
      | "cve"
      | "audit"
      | "wifi"
      | "hydra"
      | "cameradar"
      | "reports"
      | "msf"
      | "ble"
      | "geomac",
  ) {
    setJobError("");
    setJobNotice("");
    setToolboxView(module);
    setDestination("toolbox");
    setPaletteOpen(false);
    if (module === "audit") void audit.open(activeProjectId);
    if (module === "wifi") void wifi.open(activeProjectId);
    if (module === "arsenal") void arsenalTemplates.open(activeProjectId);
    if (module === "hydra") void hydra.open();
    if (module === "cameradar") cameradar.open();
    if (module === "reports") reports.clear();
    if (module === "msf") {
      setMsfProfile("normal");
      void msf.open(activeProjectId);
    }
    if (module === "ble") void ble.open(activeProjectId);
    if (module === "geomac") void geomac.open(activeProjectId);
    resetScroll();
  }

  function openMsfLab() {
    setJobError("");
    setJobNotice("");
    setMsfProfile("lab");
    setToolboxView("msf");
    setDestination("toolbox");
    setPaletteOpen(false);
    void msf.open(activeProjectId);
    resetScroll();
  }

  async function refreshCve() {
    const sequence = cveRefreshSeqRef.current + 1;
    cveRefreshSeqRef.current = sequence;
    setCveLoading(true);
    setCveError("");
    try {
      const [pack, runs] = await Promise.all([loadCvePack(), loadCveRuns(50)]);
      if (sequence !== cveRefreshSeqRef.current) return;
      setCvePack(pack);
      setCveRuns(runs);
    } catch (error) {
      if (sequence !== cveRefreshSeqRef.current) return;
      setCvePack(null);
      setCveError(`CVE pack failed. ${describeError(error)}`);
    } finally {
      if (sequence === cveRefreshSeqRef.current) setCveLoading(false);
    }
  }

  async function handleCveRun(entryId: string, variantId: string, target: string) {
    if (cveRunning) return;
    setCveRunning(true);
    setCveError("");
    setCveNotice("");
    try {
      const run = await cveRun(entryId, variantId, target);
      setCveRuns((current) => [run, ...current].slice(0, 50));
      setCveNotice(`Check finished: ${run.status} (${run.confidence}).`);
    } catch (error) {
      setCveError(`CVE check failed. ${describeError(error)}`);
    } finally {
      setCveRunning(false);
    }
  }

  async function handleLanScan(subnet: string) {
    setLanScanning(true);
    setLanError("");
    try {
      setLanReport(await lanDiscover(subnet));
    } catch (error) {
      setLanError(`Discovery failed. ${describeError(error)}`);
    } finally {
      setLanScanning(false);
    }
  }

  async function handleGlobalSearch(query: string) {
    const trimmed = query.trim();
    if (!trimmed) {
      setSearchHits([]);
      return;
    }
    setSearching(true);
    setSearchHits([]);
    try {
      setSearchHits(await search(trimmed, undefined, 12));
    } catch (error) {
      setActionError(`Search failed. ${describeError(error)}`);
    } finally {
      setSearching(false);
    }
  }

  async function handleSafetyModeChange(mode: SafetyMode) {
    if (!settings || mode === settings.safety_mode || safetySaving) return;
    setSafetySaving(true);
    setActionError("");
    try {
      const rank = { safe: 0, intrusive: 1, destructive: 2 } as const;
      const lowered = rank[mode] < rank[settings.safety_mode];
      await setSafetyMode(mode);
      setSettings((current) => (current ? { ...current, safety_mode: mode } : current));
      setNotice(
        lowered
          ? `Safety Mode changed to ${SAFETY_LABELS[mode]}. Active WiFi capture/deauth/WPS stopped and the adapter restored when needed.`
          : `Safety Mode changed to ${SAFETY_LABELS[mode]}.`,
      );
      if (lowered) {
        void wifi.refresh(activeProjectId);
        void ble.refresh(activeProjectId);
      }
      setCvePack(null);
      void refreshCve();
    } catch (error) {
      setActionError(`Safety Mode was not changed. ${describeError(error)}`);
    } finally {
      setSafetySaving(false);
    }
  }

  function handleThemeChange(next: "dark" | "light") {
    setTheme(next);
    storeTheme(next);
    setNotice(`Theme set to ${next === "dark" ? "Dark" : "Light"}.`);
  }

  async function handleBlePrivacyChange(level: BlePrivacyLevel) {
    if (!settings || level === settings.ble_privacy_level || blePrivacySaving) return;
    setBlePrivacySaving(true);
    setActionError("");
    try {
      await setBlePrivacyLevel(level);
      setSettings((current) => (current ? { ...current, ble_privacy_level: level } : current));
      setNotice(
        `BLE privacy level set to ${level.toUpperCase()}. Account and session keys remain never persisted.`,
      );
      void ble.refresh(activeProjectId);
    } catch (error) {
      setActionError(`BLE privacy was not changed. ${describeError(error)}`);
    } finally {
      setBlePrivacySaving(false);
    }
  }


  async function handleLabPackagePolicyChange(allowUnsigned: boolean) {
    if (!settings || settings.allow_unsigned_lab_packages === allowUnsigned || labPackagePolicySaving) return;
    setLabPackagePolicySaving(true);
    try {
      await setLabPackagePolicy(allowUnsigned);
      setSettings((current) =>
        current ? { ...current, allow_unsigned_lab_packages: allowUnsigned } : current,
      );
    } catch (error) {
      setActionError(`Lab package policy failed: ${describeError(error)}`);
    } finally {
      setLabPackagePolicySaving(false);
    }
  }

  async function handleAcceptTerms() {
    if (!info) return;
    setAccepting(true);
    setTermsError("");
    try {
      await acceptTerms(info.terms_version);
      setSettings((current) =>
        current ? { ...current, terms_accepted_version: info.terms_version } : current,
      );
    } catch (error) {
      setTermsError(`Terms were not accepted. ${describeError(error)}`);
    } finally {
      setAccepting(false);
    }
  }

  function navigate(next: Destination) {
    setDestination(next);
    if (next === "lab") void lab.open(activeProjectId);
    resetScroll();
    setPaletteOpen(false);
  }

  function openPalette() {
    setSearchHits([]);
    setSearching(false);
    setPaletteOpen(true);
  }

  function closePalette() {
    setPaletteOpen(false);
    paletteTriggerRef.current?.focus();
  }

  function handleGlobalKeydown(event: KeyboardEvent) {
    const termsReady = info !== null && settings !== null && settings.terms_accepted_version === info.terms_version;
    if (!termsReady || event.defaultPrevented) return;
    if ((event.ctrlKey || event.metaKey) && event.shiftKey && event.key.toLowerCase() === "p") {
      event.preventDefault();
      if (paletteOpen) {
        closePalette();
      } else {
        setPaletteOpen(true);
      }
      return;
    }
    if (
      (event.ctrlKey || event.metaKey) &&
      !event.shiftKey &&
      !event.altKey &&
      event.key >= "1" &&
      event.key <= "5"
    ) {
      const target = DESTINATIONS[Number(event.key) - 1];
      if (target) {
        event.preventDefault();
        setDestination(target.id);
        if (target.id === "lab") void lab.open(activeProjectId);
        if (paletteOpen) closePalette();
      }
    }
  }

  const destinationSpec = DESTINATIONS.find((item) => item.id === destination) ?? DESTINATIONS[0];
  const termsReady = info !== null && settings !== null && settings.terms_accepted_version === info.terms_version;

  useJobEvents((event) => {
    if (event.event === "exit") {
      hydra.handleJobExit(event.jobId, event.exit);
      cameradar.handleJobExit(event.jobId, event.exit);
      msf.handleJobExit(event.jobId, event.exit);
    }
    if (event.jobId === activeJobId) {
      if (event.event === "started") setJobStatus("running");
      if (event.event === "stdout" && event.stdout !== null) appendJobLine(event.stdout);
      if (event.event === "stderr" && event.stderr !== null) appendJobLine(`stderr: ${event.stderr}`);
      if (event.event === "exit") {
        flushJobLines();
        if (activeJobTool === "nuclei") {
          void jobStdout(event.jobId, 8 * 1024 * 1024)
            .then((text) => nucleiParseJsonl(text))
            .then((findings) => setNucleiFindings(findings.slice(0, 500)))
            .catch(() => undefined);
        }
        setJobStatus((current) =>
          current === "cancelled" ? "cancelled" : event.exit === 0 ? "exited" : "failed",
        );
        setJobNotice(`Job finished with exit code ${event.exit ?? "unknown"}.`);
        void refreshJobs();
      }
    } else if (event.event === "exit") {
      void refreshJobs();
    }
  });

  useAppShell({
    theme,
    title: booting ? "Crucible" : !termsReady ? "Crucible · Terms" : `Crucible · ${destinationSpec.label}`,
    onKeydown: handleGlobalKeydown,
    boot: () => {
      if (bootedRef.current) return;
      bootedRef.current = true;
      void hydrate();
    },
  });

  if (booting) {
    return (
      <div className="boot-screen" role="status">
        <BrandMark size={30} />
        <h1>Crucible</h1>
        <p>Reading local settings and toolchain state…</p>
      </div>
    );
  }

  if (bootError || !info || !settings) {
    return (
      <div className="boot-screen boot-failure" role="alert">
        <BrandMark size={30} />
        <h1>Crucible could not start</h1>
        <p>{bootError || "app_info or get_settings returned no data."}</p>
        <button
          type="button"
          className="btn btn-primary"
          onClick={() => {
            void hydrate();
          }}
        >
          Try again
        </button>
        <p className="boot-hint">
          Run the desktop build with <code>npm run tauri dev</code>. The browser build uses demo data
          when no Tauri runtime is present.
        </p>
      </div>
    );
  }

  if (!termsReady) {
    return (
      <TermsGate
        termsVersion={info.terms_version}
        accepting={accepting}
        error={termsError}
        onAccept={() => {
          void handleAcceptTerms();
        }}
      />
    );
  }

  const mode = settings.safety_mode;
  const installed = tools.filter((tool) => tool.installed).length;
  const activeProject = projects.find((project) => project.id === activeProjectId) ?? SCRATCH_PROJECT;
  const searchActions = searchHitActions(searchHits, {
    onProject: (projectId) => {
      void handleSelectProject(projectId);
      navigate("projects");
    },
    onTool: () => {
      setToolboxView("overview");
      navigate("toolbox");
    },
    onJob: (jobId) => {
      handleOpenJob(jobId);
    },
    onAudit: (auditId) => {
      setToolboxView("audit");
      navigate("toolbox");
      void audit.open(activeProjectId);
      void audit.selectAudit(auditId);
    },
  });

  const paletteActions: CommandAction[] = [
    ...DESTINATIONS.map((item) => ({
      id: `go-${item.id}`,
      group: "Go to",
      label: item.label,
      detail: item.description,
      icon: item.icon,
      shortcut: item.shortcut,
      run: () => navigate(item.id),
    })),
    {
      id: "run-terminal",
      group: "Run",
      label: "Open Terminal",
      detail: "Local PTY shell in the Toolbox",
      icon: "terminal",
      run: () => handleOpenModule("terminal"),
    },
    {
      id: "run-nmap",
      group: "Run",
      label: "Open Nmap",
      detail: "Profiles, live output, history and export",
      icon: "network",
      run: () => handleOpenModule("nmap"),
    },
    {
      id: "run-lan",
      group: "Run",
      label: "Open Local Network",
      detail: "Private subnet discovery and host inventory",
      icon: "wifi",
      run: () => handleOpenModule("lan"),
    },
    {
      id: "run-nuclei",
      group: "Run",
      label: "Open Nuclei",
      detail: "One target, severity filter and JSONL findings",
      icon: "search",
      run: () => handleOpenModule("nuclei"),
    },
    {
      id: "run-arsenal",
      group: "Run",
      label: "Open Arsenal",
      detail: "SearchSploit import and curated command templates",
      icon: "folder",
      run: () => handleOpenModule("arsenal"),
    },
    {
      id: "run-hydra",
      group: "Run",
      label: "Open Hydra",
      detail: "Validated credential-testing dialog with parsed findings",
      icon: "key",
      run: () => handleOpenModule("hydra"),
    },
    {
      id: "run-cameradar",
      group: "Run",
      label: "Open Cameradar",
      detail: "RTSP camera scan parser and redacted export",
      icon: "search",
      run: () => handleOpenModule("cameradar"),
    },
    {
      id: "run-reports",
      group: "Run",
      label: "Open Reports",
      detail: "Project evidence bundle with redaction",
      icon: "hard-drive",
      run: () => handleOpenModule("reports"),
    },
    {
      id: "run-msf",
      group: "Run",
      label: "Open Metasploit",
      detail: "Raw msfconsole, presets, module browser, msfvenom, sessions and lab profile",
      icon: "terminal",
      run: () => handleOpenModule("msf"),
    },
    {
      id: "run-cve",
      group: "Run",
      label: "Open CVE pack",
      detail: "Curated checks, mode filter and redacted evidence",
      icon: "shield",
      run: () => handleOpenModule("cve"),
    },
    {
      id: "run-audit",
      group: "Run",
      label: "Open Home audit",
      detail: "Scope, discovery, review, findings and report",
      icon: "home",
      run: () => handleOpenModule("audit"),
    },
    {
      id: "run-wifi",
      group: "Run",
      label: "Open WiFi isolation",
      detail: "Adapter selection, monitor capture, deauth, WPS, handshakes and wordlists",
      icon: "wifi",
      run: () => handleOpenModule("wifi"),
    },
    {
      id: "run-ble",
      group: "Run",
      label: "Open BLE / WhisperPair",
      detail: "LE scan, GATT explorer, Fast Pair model lookup, verification and simulator",
      icon: "bluetooth",
      run: () => handleOpenModule("ble"),
    },
    {
      id: "run-geomac",
      group: "Run",
      label: "Open GeoMac",
      detail: "Offline map pins, Apple WLoc lookup, JSON import and KML/CSV export",
      icon: "map",
      run: () => handleOpenModule("geomac"),
    },
    {
      id: "project-scratch",
      group: "Project",
      label: "Switch to Scratch",
      detail: activeProjectId === "scratch" ? "Scratch is active" : "Implicit project with no saved scope",
      icon: "folder",
      run: () => {
        void handleSelectProject("scratch");
      },
    },
    ...SAFETY_MODES.map((nextMode) => ({
      id: `safety-${nextMode}`,
      group: "Safety Mode",
      label: `Set Safety Mode to ${SAFETY_LABELS[nextMode]}`,
      detail: SAFETY_DESCRIPTIONS[nextMode],
      icon: SAFETY_ICONS[nextMode],
      badge: {
        text: mode === nextMode ? "Current" : SAFETY_LABELS[nextMode],
        tone: SAFETY_TONES[nextMode],
      },
      run: () => handleSafetyModeChange(nextMode),
    })),
  ];

  return (
    <div className="app-shell">
      <a className="skip-link" href="#main">
        Skip to content
      </a>
      <aside className="app-rail">
        <div className="rail-brand">
          <BrandLockup />
        </div>
        <nav className="rail-nav" aria-label="Primary">
          {DESTINATIONS.map((item, index) => (
            <button
              key={item.id}
              type="button"
              className={`nav-item${destination === item.id ? " is-active" : ""}`}
              aria-current={destination === item.id ? "page" : undefined}
              aria-keyshortcuts={`Control+${index + 1}`}
              aria-label={item.label}
              title={`${item.label} (${item.shortcut})`}
              onClick={() => {
                if (item.id === "toolbox") setToolboxView("overview");
                navigate(item.id);
              }}
            >
              <Icon name={item.icon} size={18} />
              <span className="nav-label">{item.label}</span>
            </button>
          ))}
        </nav>
        <div className="rail-footer">
          <p>Authorized testing only</p>
          <span className="rail-version">
            {info.name} v{info.version}
          </span>
        </div>
      </aside>

      <div className="app-body">
        <header className="topbar">
          <div className="topbar-context">
            <ProjectSwitcher
              projects={projects}
              activeProjectId={activeProjectId}
              onSelect={(projectId) => {
                void handleSelectProject(projectId);
              }}
              onManage={() => navigate("projects")}
            />
            <span className="crumb-separator">/</span>
            <span className="crumb">{destinationSpec.label}</span>
          </div>
          <div className="topbar-actions">
            <button
              ref={paletteTriggerRef}
              type="button"
              className="palette-trigger"
              aria-label="Open command palette"
              onClick={openPalette}
            >
              <Icon name="search" size={14} />
              <span className="palette-trigger-label">Search or run a command</span>
              <kbd>Ctrl Shift P</kbd>
            </button>
            <SafetyBadge
              mode={mode}
              saving={safetySaving}
              onChange={(next) => {
                void handleSafetyModeChange(next);
              }}
              onOpenSettings={() => navigate("settings")}
            />
          </div>
        </header>

        {mode === "destructive" ? (
          <>
            <div className="destructive-rule" aria-hidden="true" />
            <div className="destructive-banner" role="status">
              <Icon name="octagon-alert" size={14} />
              <span>
                Destructive Mode: normal-app CVE checks can affect availability. The lab and msfconsole
                are separate.
              </span>
            </div>
          </>
        ) : null}

        {notice ? (
          <div className="notice" role="status">
            <Icon name="info" size={14} />
            <span>{notice}</span>
            <button type="button" className="icon-button" aria-label="Dismiss notice" onClick={() => setNotice("")}>
              <Icon name="x" size={12} />
            </button>
          </div>
        ) : null}

        {actionError ? (
          <ErrorBanner
            title="Action failed"
            message={actionError}
            onDismiss={() => setActionError("")}
          />
        ) : null}

        {loadError ? (
          <ErrorBanner
            title="Some backend calls failed"
            message={loadError}
            onRetry={() => {
              void refreshReadings();
            }}
            onDismiss={() => setLoadError("")}
          />
        ) : null}

        <main ref={mainRef} className="page-scroll" id="main" tabIndex={-1}>
          <ErrorBoundary>
          {destination === "home" ? (
            <HomePage
              info={info}
              settings={settings}
              tools={tools}
              adapters={adapters}
              report={report}
              jobs={jobs}
              refreshing={refreshing}
              onRefresh={() => {
                void refreshReadings();
              }}
              onNavigate={navigate}
              onOpenPalette={openPalette}
              onOpenNmap={() => handleOpenModule("nmap")}
              onOpenTerminal={() => handleOpenModule("terminal")}
              onOpenJob={handleOpenJob}
            />
          ) : null}
          {destination === "projects" ? (
            <ProjectsPage
              projects={projects}
              activeProjectId={activeProjectId}
              error={loadError}
              onCreate={(name, scope) => {
                void handleCreateProject(name, scope);
              }}
              onSelect={(projectId) => {
                void handleSelectProject(projectId);
              }}
              onNavigate={navigate}
            />
          ) : null}
          {destination === "lab" ? (
            <ErrorBoundary>
              <Suspense
                fallback={
                  <div className="page">
                    <p className="muted-note">Loading Lab…</p>
                  </div>
                }
              >
                <LabPage
                  controller={lab}
                  safetyMode={mode}
                  projectId={activeProjectId}
                  projectName={activeProject.name}
                  onOpenMsfLab={openMsfLab}
                />
              </Suspense>
            </ErrorBoundary>
          ) : null}
          {destination === "toolbox" ? (
            toolboxView === "wifi" ? (
              <WifiPage
                controller={wifi}
                safetyMode={mode}
                projectId={activeProjectId}
                projectName={activeProject.name}
                onBack={closeModule}
              />
            ) : toolboxView === "lan" ? (
              <LocalNetworkPage
                report={lanReport}
                scanning={lanScanning}
                error={lanError}
                onScan={(subnet) => {
                  void handleLanScan(subnet);
                }}
                onBack={closeModule}
              />
            ) : toolboxView === "nuclei" ? (
              <NucleiPage
                findings={activeJobTool === "nuclei" ? nucleiFindings : []}
                lines={activeJobTool === "nuclei" ? jobLines : []}
                running={activeJobTool === "nuclei" && jobStatus === "running"}
                error={jobError}
                notice={jobNotice}
                onRun={(target, severities) => {
                  void handleRunNuclei(target, severities);
                }}
                onCancel={() => {
                  if (activeJobTool === "nuclei") void handleCancelJob();
                }}
                onBack={closeModule}
              />
            ) : toolboxView === "arsenal" ? (
              <ArsenalPage
                results={arsenalResults}
                entries={arsenalEntries}
                searching={arsenalSearching}
                error={arsenalError}
                notice={arsenalNotice}
                safetyMode={mode}
                projectId={activeProjectId}
                templates={arsenalTemplates}
                onSearch={(query) => {
                  void handleArsenalSearch(query);
                }}
                onImport={(hit) => {
                  void handleArsenalImport(hit);
                }}
                onBack={closeModule}
              />
            ) : toolboxView === "hydra" ? (
              <HydraPage
                controller={hydra}
                projectId={activeProjectId}
                projectName={activeProject.name}
                onBack={closeModule}
              />
            ) : toolboxView === "cameradar" ? (
              <CameradarPage
                controller={cameradar}
                projectId={activeProjectId}
                projectName={activeProject.name}
                onBack={closeModule}
              />
            ) : toolboxView === "reports" ? (
              <ReportsPage
                controller={reports}
                projectId={activeProjectId}
                projectName={activeProject.name}
                onBack={closeModule}
              />
            ) : toolboxView === "msf" ? (
              <ErrorBoundary>
                <Suspense
                  fallback={
                    <div className="page">
                      <p className="muted-note">Loading Metasploit…</p>
                    </div>
                  }
                >
                  <MetasploitPage
                    controller={msf}
                    projectId={activeProjectId}
                    projectName={activeProject.name}
                    profile={msfProfile}
                    onProfileChange={setMsfProfile}
                    onBack={closeModule}
                  />
                </Suspense>
              </ErrorBoundary>
            ) : toolboxView === "audit" ? (
              <Suspense
                fallback={
                  <div className="page">
                    <p className="muted-note">Loading Home Audit…</p>
                  </div>
                }
              >
                <HomeAuditPage
                  controller={audit}
                  safetyMode={mode}
                  projectId={activeProjectId}
                  projectName={activeProject.name}
                  onBack={closeModule}
                />
              </Suspense>
            ) : toolboxView === "cve" ? (
              <Suspense
                fallback={
                  <div className="page">
                    <p className="muted-note">Loading CVE pack…</p>
                  </div>
                }
              >
                <CvePage
                  pack={cvePack}
                  runs={cveRuns}
                  loading={cveLoading}
                  running={cveRunning}
                  error={cveError}
                  notice={cveNotice}
                  onRefresh={() => {
                    void refreshCve();
                  }}
                  onRun={(entryId, variantId, target) => {
                    void handleCveRun(entryId, variantId, target);
                  }}
                  onBack={closeModule}
                />
              </Suspense>
            ) : toolboxView === "ble" ? (
              <ErrorBoundary>
                <Suspense
                  fallback={
                    <div className="page">
                      <p className="muted-note">Loading BLE…</p>
                    </div>
                  }
                >
                  <BlePage
                    controller={ble}
                    safetyMode={mode}
                    blePrivacy={settings.ble_privacy_level}
                    projectId={activeProjectId}
                    projectName={activeProject.name}
                    onBack={closeModule}
                  />
                </Suspense>
              </ErrorBoundary>
            ) : toolboxView === "geomac" ? (
              <ErrorBoundary>
                <Suspense
                  fallback={
                    <div className="page">
                      <p className="muted-note">Loading GeoMac…</p>
                    </div>
                  }
                >
                  <GeomacPage
                    controller={geomac}
                    projectId={activeProjectId}
                    projectName={activeProject.name}
                    onBack={closeModule}
                  />
                </Suspense>
              </ErrorBoundary>
            ) : toolboxView === "terminal" ? (
              <ErrorBoundary>
                <Suspense
                  fallback={
                    <div className="page">
                      <p className="muted-note">Loading terminal…</p>
                    </div>
                  }
                >
                  <TerminalPage onBack={closeModule} />
                </Suspense>
              </ErrorBoundary>
            ) : toolboxView === "nmap" ? (
              <NmapPage
                profiles={nmapProfiles}
                jobs={jobs}
                activeJobId={activeJobTool === "nmap" ? activeJobId : null}
                activeLines={activeJobTool === "nmap" ? jobLines : []}
                activeStatus={activeJobTool === "nmap" ? jobStatus : null}
                error={jobError}
                notice={jobNotice}
                onRun={(profileId, target, extraArgs) => {
                  void handleRunNmap(profileId, target, extraArgs);
                }}
                onCancel={() => {
                  void handleCancelJob();
                }}
                onExport={(format) => {
                  void handleExportJob(format);
                }}
                onBack={closeModule}
              />
            ) : (
              <Suspense
                fallback={
                  <div className="page">
                    <p className="muted-note">Loading Toolbox…</p>
                  </div>
                }
              >
                <ToolboxPage
                  tools={tools}
                  adapters={adapters}
                  refreshing={refreshing}
                  onRefresh={() => {
                    void refreshReadings();
                  }}
                  onNavigate={navigate}
                  onOpenModule={handleOpenModule}
                />
              </Suspense>
            )
          ) : null}
          {destination === "settings" ? (
            <Suspense
              fallback={
                <div className="page">
                  <p className="muted-note">Loading Settings…</p>
                </div>
              }
            >
              <SettingsPage
                info={info}
                settings={settings}
                theme={theme}
                safetySaving={safetySaving}
                blePrivacySaving={blePrivacySaving}
                labPackagePolicySaving={labPackagePolicySaving}
                onThemeChange={handleThemeChange}
                onSafetyModeChange={(next) => {
                  void handleSafetyModeChange(next);
                }}
                onBlePrivacyChange={(next) => {
                  void handleBlePrivacyChange(next);
                }}
                onLabPackagePolicyChange={(next) => {
                  void handleLabPackagePolicyChange(next);
                }}
              />
            </Suspense>
          ) : null}
          </ErrorBoundary>
        </main>

        <footer className="statusbar">
          <span>Project: {activeProject.name}</span>
          <span>Safety: {SAFETY_LABELS[mode]}</span>
          <span>
            {installed}/{tools.length} tools
          </span>
          <span>{adapters.length} adapters</span>
          <span className="statusbar-spacer" />
          <span>Normal app only</span>
          <span>
            {info.name} v{info.version}
          </span>
        </footer>
      </div>

      {paletteOpen ? (
        <Suspense fallback={null}>
          <CommandPalette
            actions={paletteActions}
            searchHits={searchActions}
            searching={searching}
            onClose={closePalette}
            onGlobalSearch={(query) => {
              void handleGlobalSearch(query);
            }}
          />
        </Suspense>
      ) : null}
    </div>
  );
}

export default App;
