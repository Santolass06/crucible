import { useRef, useState } from "react";
import { BrandLockup, BrandMark } from "./components/Brand";
import { CommandPalette, type CommandAction } from "./components/CommandPalette";
import { ErrorBanner } from "./components/ErrorBanner";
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
import { HomePage } from "./pages/HomePage";
import { LabPage } from "./pages/LabPage";
import { ProjectsPage } from "./pages/ProjectsPage";
import { SettingsPage } from "./pages/SettingsPage";
import { ToolboxPage } from "./pages/ToolboxPage";
import type { SafetyMode } from "./features/safety/model";
import { useAppShell } from "./platform/effects";
import {
  acceptTerms,
  appInfo as loadAppInfo,
  doctor as loadDoctor,
  getSettings,
  listAdapters as loadAdapters,
  listTools as loadTools,
  setSafetyMode,
  type Adapter,
  type AppInfo,
  type DoctorReport,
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
  const [accepting, setAccepting] = useState(false);
  const [termsError, setTermsError] = useState("");
  const [projectName, setProjectName] = useState("Scratch");
  const paletteTriggerRef = useRef<HTMLButtonElement>(null);
  const bootedRef = useRef(false);

  async function hydrate() {
    setBooting(true);
    setBootError("");
    setLoadError("");
    setTermsError("");
    const [infoResult, settingsResult, toolsResult, doctorResult, adapterResult] = await Promise.allSettled([
      loadAppInfo(),
      getSettings(),
      loadTools(),
      loadDoctor(),
      loadAdapters(),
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

    const nextTools =
      toolsResult.status === "fulfilled"
        ? toolsResult.value
        : doctorResult.status === "fulfilled"
          ? doctorResult.value.tools
          : [];
    const nextAdapters =
      adapterResult.status === "fulfilled"
        ? adapterResult.value
        : doctorResult.status === "fulfilled"
          ? doctorResult.value.adapters
          : [];
    setTools(nextTools);
    setAdapters(nextAdapters);
    setReport(doctorResult.status === "fulfilled" ? doctorResult.value : null);

    const failures: string[] = [];
    if (toolsResult.status === "rejected") failures.push(`list_tools: ${describeError(toolsResult.reason)}`);
    if (doctorResult.status === "rejected") failures.push(`doctor: ${describeError(doctorResult.reason)}`);
    if (adapterResult.status === "rejected") failures.push(`list_adapters: ${describeError(adapterResult.reason)}`);
    setLoadError(failures.length > 0 ? failures.join(" · ") : "");
    setBooting(false);
  }

  async function refreshReadings() {
    setRefreshing(true);
    setActionError("");
    setLoadError("");
    const [toolsResult, doctorResult, adapterResult] = await Promise.allSettled([
      loadTools(),
      loadDoctor(),
      loadAdapters(),
    ]);
    const failures: string[] = [];

    if (toolsResult.status === "fulfilled") {
      setTools(toolsResult.value);
    } else {
      failures.push(`list_tools: ${describeError(toolsResult.reason)}`);
    }

    if (doctorResult.status === "fulfilled") {
      setReport(doctorResult.value);
      if (doctorResult.value.tools.length > 0) setTools(doctorResult.value.tools);
      if (adapterResult.status === "rejected" && doctorResult.value.adapters.length > 0) {
        setAdapters(doctorResult.value.adapters);
      }
    } else {
      failures.push(`doctor: ${describeError(doctorResult.reason)}`);
    }

    if (adapterResult.status === "fulfilled") {
      setAdapters(adapterResult.value);
    } else if (doctorResult.status === "rejected") {
      failures.push(`list_adapters: ${describeError(adapterResult.reason)}`);
    }

    setRefreshing(false);
    if (failures.length > 0) {
      setActionError(`Doctor refresh was incomplete. ${failures.join(" · ")}`);
    } else {
      setNotice("Doctor refreshed. Toolchain, helper, adapters, and disk are current.");
    }
  }

  async function handleSafetyModeChange(mode: SafetyMode) {
    if (!settings || mode === settings.safety_mode || safetySaving) return;
    setSafetySaving(true);
    setActionError("");
    try {
      await setSafetyMode(mode);
      setSettings((current) => (current ? { ...current, safety_mode: mode } : current));
      setNotice(`Safety Mode changed to ${SAFETY_LABELS[mode]}.`);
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
    setPaletteOpen(false);
  }

  function openPalette() {
    setPaletteOpen(true);
  }

  function closePalette() {
    setPaletteOpen(false);
    paletteTriggerRef.current?.focus();
  }

  function switchToScratch() {
    setProjectName("Scratch");
    setNotice("Scratch is the active project.");
  }

  function runGlobalSearch(query: string) {
    setNotice(
      query
        ? `Global search is not indexed yet. “${query}” was not searched.`
        : "Global search arrives with the local index in M1.",
    );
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
        if (paletteOpen) closePalette();
      }
    }
  }

  const destinationSpec = DESTINATIONS.find((item) => item.id === destination) ?? DESTINATIONS[0];
  const termsReady = info !== null && settings !== null && settings.terms_accepted_version === info.terms_version;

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
      id: "project-scratch",
      group: "Project",
      label: "Switch to Scratch",
      detail: projectName === "Scratch" ? "Scratch is active" : "Implicit project with no saved scope",
      icon: "folder",
      run: switchToScratch,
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
              onClick={() => navigate(item.id)}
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
              projectName={projectName}
              onScratch={switchToScratch}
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

        <main className="page-scroll" id="main" tabIndex={-1}>
          {destination === "home" ? (
            <HomePage
              info={info}
              settings={settings}
              tools={tools}
              adapters={adapters}
              report={report}
              refreshing={refreshing}
              onRefresh={() => {
                void refreshReadings();
              }}
              onNavigate={navigate}
              onOpenPalette={openPalette}
            />
          ) : null}
          {destination === "projects" ? (
            <ProjectsPage projectName={projectName} onNavigate={navigate} />
          ) : null}
          {destination === "lab" ? <LabPage safetyMode={mode} /> : null}
          {destination === "toolbox" ? (
            <ToolboxPage
              tools={tools}
              adapters={adapters}
              refreshing={refreshing}
              onRefresh={() => {
                void refreshReadings();
              }}
              onNavigate={navigate}
            />
          ) : null}
          {destination === "settings" ? (
            <SettingsPage
              info={info}
              settings={settings}
              theme={theme}
              safetySaving={safetySaving}
              onThemeChange={handleThemeChange}
              onSafetyModeChange={(next) => {
                void handleSafetyModeChange(next);
              }}
            />
          ) : null}
        </main>

        <footer className="statusbar">
          <span>Project: {projectName}</span>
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
        <CommandPalette actions={paletteActions} onClose={closePalette} onGlobalSearch={runGlobalSearch} />
      ) : null}
    </div>
  );
}

export default App;
