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
  SAFETY_DESCRIPTION_KEYS,
  SAFETY_ICONS,
  SAFETY_LABEL_KEYS,
  SAFETY_MODES,
  SAFETY_TONES,
} from "./components/safety";
import { I18nProvider, ensureCatalog, makeTranslator, type Language } from "./i18n";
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
import { useSettingsLifecycle } from "./features/settings/useSettingsLifecycle";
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
  setLanguage,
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
  const [languageSaving, setLanguageSaving] = useState(false);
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
  const settingsLifecycle = useSettingsLifecycle({
    onCvePackChanged: () => {
      void refreshCve();
    },
    onDataDeleted: async () => {
      await hydrate();
    },
  });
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
  const language: Language = settings?.language ?? "en";
  const t = makeTranslator(language);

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

    if (settingsResult.status === "fulfilled") {
      await ensureCatalog(settingsResult.value.language);
    } else {
      await ensureCatalog("en");
    }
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
      setNotice(t("app.notice.doctorRefreshed"));
      void refreshJobs();
      void searchReindex().catch(() => undefined);
    } catch (error) {
      setActionError(t("app.error.doctorRefresh", { error: describeError(error) }));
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
      setNotice(
        t("app.notice.projectSwitched", {
          name: projects.find((project) => project.id === projectId)?.name ?? projectId,
        }),
      );
    } catch (error) {
      setActionError(t("app.error.projectNotSaved", { error: describeError(error) }));
    }
  }

  async function handleCreateProject(name: string, scope: string) {
    setActionError("");
    try {
      const project = await createProject(name, scope);
      setProjects((current) => [...current, project]);
      await handleSelectProject(project.id);
      setNotice(t("app.notice.projectCreated", { name: project.name }));
    } catch (error) {
      setActionError(t("app.error.projectNotCreated", { error: describeError(error) }));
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
      const modeLabel = t(SAFETY_LABEL_KEYS[mode]);
      setNotice(
        lowered
          ? t("app.notice.safetyLowered", { mode: modeLabel })
          : t("app.notice.safetyChanged", { mode: modeLabel }),
      );
      if (lowered) {
        void wifi.refresh(activeProjectId);
        void ble.refresh(activeProjectId);
      }
      setCvePack(null);
      void refreshCve();
    } catch (error) {
      setActionError(t("app.error.safetyNotChanged", { error: describeError(error) }));
    } finally {
      setSafetySaving(false);
    }
  }

  function handleThemeChange(next: "dark" | "light") {
    setTheme(next);
    storeTheme(next);
    setNotice(
      t("app.notice.themeChanged", {
        theme: next === "dark" ? t("settings.theme.dark") : t("settings.theme.light"),
      }),
    );
  }

  async function handleBlePrivacyChange(level: BlePrivacyLevel) {
    if (!settings || level === settings.ble_privacy_level || blePrivacySaving) return;
    setBlePrivacySaving(true);
    setActionError("");
    try {
      await setBlePrivacyLevel(level);
      setSettings((current) => (current ? { ...current, ble_privacy_level: level } : current));
      setNotice(t("app.notice.blePrivacy", { level: level.toUpperCase() }));
      void ble.refresh(activeProjectId);
    } catch (error) {
      setActionError(t("app.error.blePrivacyNotChanged", { error: describeError(error) }));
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
      setActionError(t("app.error.labPolicyFailed", { error: describeError(error) }));
    } finally {
      setLabPackagePolicySaving(false);
    }
  }

  async function handleLanguageChange(next: Language) {
    if (!settings || settings.language === next || languageSaving) return;
    setLanguageSaving(true);
    setActionError("");
    try {
      await ensureCatalog(next);
      const updated = await setLanguage(next);
      setSettings(updated);
      const nextLabel = next === "pt-PT" ? "Português (Portugal)" : "English";
      setNotice(makeTranslator(next)("app.notice.language", { language: nextLabel }));
    } catch (error) {
      setActionError(
        makeTranslator(language)("app.error.languageNotChanged", { error: describeError(error) }),
      );
    } finally {
      setLanguageSaving(false);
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
      if (destination === "settings") void settingsLifecycle.open();
    } catch (error) {
      setTermsError(t("app.error.termsNotAccepted", { error: describeError(error) }));
    } finally {
      setAccepting(false);
    }
  }

  function navigate(next: Destination) {
    setDestination(next);
    if (next === "lab") void lab.open(activeProjectId);
    if (next === "settings") void settingsLifecycle.open();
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
        if (target.id === "settings") void settingsLifecycle.open();
        if (paletteOpen) closePalette();
      }
    }
  }

  const destinationSpec = DESTINATIONS.find((item) => item.id === destination) ?? DESTINATIONS[0];
  const destinationLabel = t(destinationSpec.labelKey);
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
    language,
    title: booting
      ? "Crucible"
      : !termsReady
        ? t("app.termsTitle")
        : t("app.destinationTitle", { destination: destinationLabel }),
    onKeydown: handleGlobalKeydown,
    boot: () => {
      if (bootedRef.current) return;
      bootedRef.current = true;
      void hydrate();
    },
  });

  if (booting) {
    return (
      <I18nProvider language={language}>
        <div className="boot-screen" role="status">
          <BrandMark size={30} />
          <h1>Crucible</h1>
          <p>{t("app.boot.reading")}</p>
        </div>
      </I18nProvider>
    );
  }

  if (bootError || !info || !settings) {
    return (
      <I18nProvider language={language}>
        <div className="boot-screen boot-failure" role="alert">
          <BrandMark size={30} />
          <h1>{t("app.boot.failedTitle")}</h1>
          <p>{bootError || t("app.boot.failedBody")}</p>
          <button
            type="button"
            className="btn btn-primary"
            onClick={() => {
              void hydrate();
            }}
          >
            {t("app.boot.retry")}
          </button>
          <p className="boot-hint">{t("app.boot.hint")}</p>
        </div>
      </I18nProvider>
    );
  }

  if (!termsReady) {
    return (
      <I18nProvider language={language}>
        <TermsGate
          termsVersion={info.terms_version}
          accepting={accepting}
          error={termsError}
          onAccept={() => {
            void handleAcceptTerms();
          }}
        />
      </I18nProvider>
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
      group: t("palette.group.goTo"),
      label: t(item.labelKey),
      detail: t(item.descriptionKey),
      icon: item.icon,
      shortcut: item.shortcut,
      run: () => navigate(item.id),
    })),
    {
      id: "run-terminal",
      group: t("palette.group.run"),
      label: t("palette.openTerminal"),
      detail: t("palette.openTerminalDetail"),
      icon: "terminal",
      run: () => handleOpenModule("terminal"),
    },
    {
      id: "run-nmap",
      group: t("palette.group.run"),
      label: t("palette.openNmap"),
      detail: t("palette.openNmapDetail"),
      icon: "network",
      run: () => handleOpenModule("nmap"),
    },
    {
      id: "run-lan",
      group: t("palette.group.run"),
      label: t("palette.openLan"),
      detail: t("palette.openLanDetail"),
      icon: "wifi",
      run: () => handleOpenModule("lan"),
    },
    {
      id: "run-nuclei",
      group: t("palette.group.run"),
      label: t("palette.openNuclei"),
      detail: t("palette.openNucleiDetail"),
      icon: "search",
      run: () => handleOpenModule("nuclei"),
    },
    {
      id: "run-arsenal",
      group: t("palette.group.run"),
      label: t("palette.openArsenal"),
      detail: t("palette.openArsenalDetail"),
      icon: "folder",
      run: () => handleOpenModule("arsenal"),
    },
    {
      id: "run-hydra",
      group: t("palette.group.run"),
      label: t("palette.openHydra"),
      detail: t("palette.openHydraDetail"),
      icon: "key",
      run: () => handleOpenModule("hydra"),
    },
    {
      id: "run-cameradar",
      group: t("palette.group.run"),
      label: t("palette.openCameradar"),
      detail: t("palette.openCameradarDetail"),
      icon: "search",
      run: () => handleOpenModule("cameradar"),
    },
    {
      id: "run-reports",
      group: t("palette.group.run"),
      label: t("palette.openReports"),
      detail: t("palette.openReportsDetail"),
      icon: "hard-drive",
      run: () => handleOpenModule("reports"),
    },
    {
      id: "run-msf",
      group: t("palette.group.run"),
      label: t("palette.openMsf"),
      detail: t("palette.openMsfDetail"),
      icon: "terminal",
      run: () => handleOpenModule("msf"),
    },
    {
      id: "run-cve",
      group: t("palette.group.run"),
      label: t("palette.openCve"),
      detail: t("palette.openCveDetail"),
      icon: "shield",
      run: () => handleOpenModule("cve"),
    },
    {
      id: "run-audit",
      group: t("palette.group.run"),
      label: t("palette.openAudit"),
      detail: t("palette.openAuditDetail"),
      icon: "home",
      run: () => handleOpenModule("audit"),
    },
    {
      id: "run-wifi",
      group: t("palette.group.run"),
      label: t("palette.openWifi"),
      detail: t("palette.openWifiDetail"),
      icon: "wifi",
      run: () => handleOpenModule("wifi"),
    },
    {
      id: "run-ble",
      group: t("palette.group.run"),
      label: t("palette.openBle"),
      detail: t("palette.openBleDetail"),
      icon: "bluetooth",
      run: () => handleOpenModule("ble"),
    },
    {
      id: "run-geomac",
      group: t("palette.group.run"),
      label: t("palette.openGeomac"),
      detail: t("palette.openGeomacDetail"),
      icon: "map",
      run: () => handleOpenModule("geomac"),
    },
    {
      id: "project-scratch",
      group: t("palette.group.project"),
      label: t("palette.switchScratch"),
      detail:
        activeProjectId === "scratch"
          ? t("palette.scratchActive")
          : t("palette.scratchDetail"),
      icon: "folder",
      run: () => {
        void handleSelectProject("scratch");
      },
    },
    ...SAFETY_MODES.map((nextMode) => ({
      id: `safety-${nextMode}`,
      group: t("palette.group.safety"),
      label: t("safety.setTo", { mode: t(SAFETY_LABEL_KEYS[nextMode]) }),
      detail: t(SAFETY_DESCRIPTION_KEYS[nextMode]),
      icon: SAFETY_ICONS[nextMode],
      badge: {
        text: mode === nextMode ? t("safety.current") : t(SAFETY_LABEL_KEYS[nextMode]),
        tone: SAFETY_TONES[nextMode],
      },
      run: () => handleSafetyModeChange(nextMode),
    })),
  ];

  return (
    <I18nProvider language={language}>
    <div className="app-shell">
      <a className="skip-link" href="#main">
        {t("app.skipToContent")}
      </a>
      <aside className="app-rail">
        <div className="rail-brand">
          <BrandLockup />
        </div>
        <nav className="rail-nav" aria-label={t("app.primaryNav")}>
          {DESTINATIONS.map((item, index) => (
            <button
              key={item.id}
              type="button"
              className={`nav-item${destination === item.id ? " is-active" : ""}`}
              aria-current={destination === item.id ? "page" : undefined}
              aria-keyshortcuts={`Control+${index + 1}`}
              aria-label={t(item.labelKey)}
              title={`${t(item.labelKey)} (${item.shortcut})`}
              onClick={() => {
                if (item.id === "toolbox") setToolboxView("overview");
                navigate(item.id);
              }}
            >
              <Icon name={item.icon} size={18} />
              <span className="nav-label">{t(item.labelKey)}</span>
            </button>
          ))}
        </nav>
        <div className="rail-footer">
          <p>{t("app.authorizedOnly")}</p>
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
            <span className="crumb">{destinationLabel}</span>
          </div>
          <div className="topbar-actions">
            <button
              ref={paletteTriggerRef}
              type="button"
              className="palette-trigger"
              aria-label={t("app.openPalette")}
              onClick={openPalette}
            >
              <Icon name="search" size={14} />
              <span className="palette-trigger-label">{t("app.paletteTrigger")}</span>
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
              <span>{t("app.destructiveBanner")}</span>
            </div>
          </>
        ) : null}

        {notice ? (
          <div className="notice" role="status">
            <Icon name="info" size={14} />
            <span>{notice}</span>
            <button
              type="button"
              className="icon-button"
              aria-label={t("app.error.dismiss")}
              onClick={() => setNotice("")}
            >
              <Icon name="x" size={12} />
            </button>
          </div>
        ) : null}

        {actionError ? (
          <ErrorBanner
            title={t("app.error.actionFailed")}
            message={actionError}
            onDismiss={() => setActionError("")}
          />
        ) : null}

        {loadError ? (
          <ErrorBanner
            title={t("app.error.backendFailed")}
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
                    <p className="muted-note">{t("app.loading.lab")}</p>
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
                      <p className="muted-note">{t("app.loading.msf")}</p>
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
                    <p className="muted-note">{t("app.loading.audit")}</p>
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
                    <p className="muted-note">{t("app.loading.cve")}</p>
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
                      <p className="muted-note">{t("app.loading.ble")}</p>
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
                      <p className="muted-note">{t("app.loading.geomac")}</p>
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
                      <p className="muted-note">{t("app.loading.terminal")}</p>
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
                    <p className="muted-note">{t("app.loading.toolbox")}</p>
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
                  <p className="muted-note">{t("app.loading.settings")}</p>
                </div>
              }
            >
              <SettingsPage
                info={info}
                settings={settings}
                theme={theme}
                cvePack={cvePack}
                lifecycle={settingsLifecycle}
                safetySaving={safetySaving}
                blePrivacySaving={blePrivacySaving}
                labPackagePolicySaving={labPackagePolicySaving}
                languageSaving={languageSaving}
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
                onLanguageChange={(next) => {
                  void handleLanguageChange(next);
                }}
              />
            </Suspense>
          ) : null}
          </ErrorBoundary>
        </main>

        <footer className="statusbar">
          <span>{t("app.status.project", { name: activeProject.name })}</span>
          <span>{t("app.status.safety", { mode: t(SAFETY_LABEL_KEYS[mode]) })}</span>
          <span>{t("app.status.tools", { installed, total: tools.length })}</span>
          <span>{t("app.status.adapters", { count: adapters.length })}</span>
          <span className="statusbar-spacer" />
          <span>{t("app.status.normalAppOnly")}</span>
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
    </I18nProvider>
  );
}

export default App;
