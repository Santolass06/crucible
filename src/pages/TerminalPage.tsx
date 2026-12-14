import { useRef, useState } from "react";
import { EmptyState } from "../components/EmptyState";
import { ErrorBanner } from "../components/ErrorBanner";
import { Icon } from "../components/Icon";
import { PageHeader } from "../components/PageHeader";
import {
  activateTab,
  addTab,
  closeTab,
  initialTerminalTabs,
  isMultilinePaste,
  MAX_TERMINAL_TABS,
  replaceTab,
  sanitizePaste,
  type TerminalStatus,
  type TerminalTab,
  type TerminalTabs,
} from "../features/terminal/model";
import {
  useAutoOpenTerminal,
  useTerminalSession,
  type TerminalHandle,
} from "../platform/terminal-effects";
import { terminalClose, terminalOpen } from "../platform/terminal";
import "@xterm/xterm/css/xterm.css";
import "./terminal.css";

type TerminalPageProps = {
  onBack: () => void;
};

type TerminalViewProps = {
  tab: TerminalTab;
  active: boolean;
  onExit: (tabId: string, code: number) => void;
  onError: (tabId: string, message: string) => void;
  onReady: (tabId: string, handle: TerminalHandle | null) => void;
};

type StatusView = {
  tone: TerminalStatus | "idle";
  label: string;
};

const DEFAULT_COLS = 80;
const DEFAULT_ROWS = 24;

function describeError(error: unknown): string {
  return error instanceof Error ? error.message : String(error);
}

function describeStatus(tab: TerminalTab | null): StatusView {
  if (!tab) return { tone: "idle", label: "No session open" };
  switch (tab.status) {
    case "connecting":
      return { tone: "connecting", label: "Connecting to the local shell…" };
    case "running":
      return { tone: "running", label: "Shell running" };
    case "exited":
      return { tone: "exited", label: `Process exited (code ${tab.exitCode ?? 0})` };
    case "error":
      return { tone: "error", label: tab.error ?? "Terminal error" };
  }
}

function TerminalView({ tab, active, onExit, onError, onReady }: TerminalViewProps) {
  const [container, setContainer] = useState<HTMLDivElement | null>(null);

  useTerminalSession({
    sessionId: tab.sessionId ?? "",
    container,
    active,
    onExit: (code) => onExit(tab.id, code),
    onError: (message) => onError(tab.id, message),
    onReady: (handle) => onReady(tab.id, handle),
  });

  return <div className="terminal-xterm" ref={setContainer} />;
}

export function TerminalPage({ onBack }: TerminalPageProps) {
  const [tabs, setTabs] = useState<TerminalTabs>(initialTerminalTabs);
  const [opening, setOpening] = useState(false);
  const [actionError, setActionError] = useState("");
  const [clipboardError, setClipboardError] = useState("");
  const tabsRef = useRef(tabs);
  const handlesRef = useRef(new Map<string, TerminalHandle>());
  const openingRef = useRef(false);
  const mountedRef = useRef(true);
  tabsRef.current = tabs;

  useAutoOpenTerminal(
    () => {
      void openTerminal();
    },
    () => {
      mountedRef.current = false;
    },
  );

  const activeTab = tabs.tabs.find((tab) => tab.id === tabs.activeId) ?? null;
  const status = describeStatus(activeTab);
  const isFull = tabs.tabs.length >= MAX_TERMINAL_TABS;

  function commit(next: TerminalTabs) {
    tabsRef.current = next;
    setTabs(next);
  }

  async function openTerminal() {
    if (openingRef.current || tabsRef.current.tabs.length >= MAX_TERMINAL_TABS) return;
    openingRef.current = true;
    setOpening(true);
    setActionError("");
    setClipboardError("");
    const next = addTab(tabsRef.current);
    const created = next.tabs[next.tabs.length - 1];
    commit(next);
    try {
      const sessionId = await terminalOpen(DEFAULT_COLS, DEFAULT_ROWS);
      if (!mountedRef.current || !tabsRef.current.tabs.some((tab) => tab.id === created.id)) {
        void terminalClose(sessionId).catch(() => undefined);
        return;
      }
      commit(replaceTab(tabsRef.current, created.id, { sessionId, status: "running" }));
    } catch (error) {
      commit(
        replaceTab(tabsRef.current, created.id, {
          status: "error",
          error: describeError(error),
        }),
      );
    } finally {
      openingRef.current = false;
      setOpening(false);
    }
  }

  function handleExit(tabId: string, code: number) {
    commit(replaceTab(tabsRef.current, tabId, { status: "exited", exitCode: code }));
  }

  function handleSessionError(tabId: string, message: string) {
    commit(replaceTab(tabsRef.current, tabId, { status: "error", error: message }));
  }

  function handleReady(tabId: string, handle: TerminalHandle | null) {
    if (handle) {
      handlesRef.current.set(tabId, handle);
    } else {
      handlesRef.current.delete(tabId);
    }
  }

  function closeTerminalTab(tabId: string) {
    handlesRef.current.delete(tabId);
    commit(closeTab(tabsRef.current, tabId));
  }

  async function copySelection() {
    if (!activeTab) return;
    const handle = handlesRef.current.get(activeTab.id);
    if (!handle) {
      setClipboardError("The terminal is still starting. Select text once it is ready.");
      return;
    }
    const text = handle.selection();
    if (!text) {
      setClipboardError("Select text in the terminal before copying.");
      return;
    }
    if (!navigator.clipboard?.writeText) {
      setClipboardError("Clipboard write is unavailable in this build.");
      return;
    }
    try {
      await navigator.clipboard.writeText(text);
      setClipboardError("");
    } catch (error) {
      setClipboardError(`Copy failed: ${describeError(error)}`);
    }
  }

  async function pasteClipboard() {
    if (!activeTab?.sessionId || activeTab.status !== "running") return;
    const handle = handlesRef.current.get(activeTab.id);
    if (!handle) {
      setClipboardError("The terminal is still starting. Paste once it is ready.");
      return;
    }
    if (!navigator.clipboard?.readText) {
      setClipboardError("Clipboard read is unavailable in this build.");
      return;
    }
    try {
      const text = sanitizePaste(await navigator.clipboard.readText());
      if (!text) return;
      if (isMultilinePaste(text) && !window.confirm("Paste multiple lines into the shell?")) {
        return;
      }
      handle.paste(text);
      setClipboardError("");
    } catch (error) {
      setClipboardError(`Paste failed: ${describeError(error)}`);
    }
  }

  return (
    <div className="page terminal-page">
      <PageHeader
        eyebrow="Local PTY"
        title="Terminal"
        description="A user shell on this machine. Up to four sessions; closing a tab ends its child process."
        actions={
          <button type="button" className="btn" onClick={onBack}>
            <Icon name="arrow-right" size={14} className="terminal-back-icon" />
            Back
          </button>
        }
      />

      {actionError ? (
        <ErrorBanner
          title="Terminal action failed"
          message={actionError}
          onDismiss={() => setActionError("")}
        />
      ) : null}

      {clipboardError ? (
        <ErrorBanner
          title="Clipboard unavailable"
          message={clipboardError}
          onDismiss={() => setClipboardError("")}
        />
      ) : null}

      <section className="terminal-shell" aria-label="Terminal sessions">
        <div className="terminal-tabstrip" role="tablist" aria-label="Terminal tabs">
          {tabs.tabs.map((tab) => {
            const isActive = tab.id === tabs.activeId;
            return (
              <div key={tab.id} className={`terminal-tab${isActive ? " is-active" : ""}`}>
                <button
                  type="button"
                  role="tab"
                  id={`terminal-tab-${tab.id}`}
                  aria-selected={isActive}
                  aria-controls={`terminal-pane-${tab.id}`}
                  tabIndex={isActive ? 0 : -1}
                  className="terminal-tab-main"
                  onClick={() => commit(activateTab(tabsRef.current, tab.id))}
                >
                  <span
                    className={`terminal-tab-dot terminal-tab-dot-${tab.status}`}
                    aria-hidden="true"
                  />
                  <span className="terminal-tab-title">{tab.title}</span>
                  {tab.status === "exited" ? (
                    <span className="terminal-tab-code mono">{tab.exitCode ?? 0}</span>
                  ) : null}
                </button>
                <button
                  type="button"
                  className="icon-button terminal-tab-close"
                  aria-label={`Close ${tab.title}`}
                  title={`Close ${tab.title}`}
                  onClick={() => closeTerminalTab(tab.id)}
                >
                  <Icon name="x" size={12} />
                </button>
              </div>
            );
          })}
          <button
            type="button"
            className="terminal-new-tab"
            aria-label="New terminal tab"
            title={isFull ? "Four terminals is the maximum" : "New terminal tab"}
            disabled={isFull || opening}
            onClick={() => {
              void openTerminal();
            }}
          >
            <Icon name="plus" size={14} />
            <span>{opening ? "Opening…" : "New tab"}</span>
          </button>
        </div>

        <div className="terminal-toolbar">
          <div className="terminal-toolbar-actions">
            <button
              type="button"
              className="btn btn-sm"
              title="Copy the terminal selection"
              disabled={!activeTab?.sessionId}
              onClick={() => {
                void copySelection();
              }}
            >
              Copy
            </button>
            <button
              type="button"
              className="btn btn-sm"
              title="Paste the clipboard into the shell"
              disabled={!activeTab || activeTab.status !== "running"}
              onClick={() => {
                void pasteClipboard();
              }}
            >
              Paste
            </button>
            <span className="terminal-count mono">
              {tabs.tabs.length}/{MAX_TERMINAL_TABS} tabs
            </span>
          </div>
          <div
            className={`terminal-status terminal-status-${status.tone}`}
            role="status"
            aria-live="polite"
          >
            <span className="terminal-status-dot" aria-hidden="true" />
            <span className="terminal-status-label" title={status.label}>
              {status.label}
            </span>
          </div>
        </div>

        <div className="terminal-viewport">
          {tabs.tabs.map((tab) => {
            const isActive = tab.id === tabs.activeId;
            return (
              <div
                key={tab.id}
                id={`terminal-pane-${tab.id}`}
                role="tabpanel"
                aria-labelledby={`terminal-tab-${tab.id}`}
                aria-hidden={!isActive}
                className={`terminal-pane${isActive ? " is-active" : ""}`}
              >
                {tab.sessionId ? (
                  <TerminalView
                    tab={tab}
                    active={isActive}
                    onExit={handleExit}
                    onError={handleSessionError}
                    onReady={handleReady}
                  />
                ) : (
                  <div className="terminal-pane-note">
                    {tab.status === "error"
                      ? tab.error ?? "The session could not be opened."
                      : "Starting the local shell…"}
                  </div>
                )}
              </div>
            );
          })}
          {tabs.tabs.length === 0 ? (
            <div className="terminal-empty">
              <EmptyState
                icon="terminal"
                title="No terminal session"
                description="Open a local shell to run a command. The PTY writes as your user, not as root."
                action={
                  <button
                    type="button"
                    className="btn btn-primary btn-sm"
                    onClick={() => {
                      void openTerminal();
                    }}
                  >
                    <Icon name="plus" size={14} />
                    New terminal
                  </button>
                }
              />
            </div>
          ) : null}
        </div>
      </section>
    </div>
  );
}
