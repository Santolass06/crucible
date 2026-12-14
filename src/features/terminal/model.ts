export const MAX_TERMINAL_TABS = 4;

export type TerminalStatus = "connecting" | "running" | "exited" | "error";

export type TerminalTab = {
  id: string;
  title: string;
  sessionId: string | null;
  status: TerminalStatus;
  exitCode: number | null;
  error: string | null;
};

export type TerminalTabs = {
  tabs: TerminalTab[];
  activeId: string | null;
  nextNumber: number;
};

const FIRST_NUMBER = 1;

export function initialTerminalTabs(): TerminalTabs {
  return { tabs: [], activeId: null, nextNumber: FIRST_NUMBER };
}

export function addTab(state: TerminalTabs): TerminalTabs {
  if (state.tabs.length >= MAX_TERMINAL_TABS) return state;
  const number = state.nextNumber;
  const tab: TerminalTab = {
    id: `terminal-${number}`,
    title: `Terminal ${number}`,
    sessionId: null,
    status: "connecting",
    exitCode: null,
    error: null,
  };
  return {
    tabs: [...state.tabs, tab],
    activeId: tab.id,
    nextNumber: number + 1,
  };
}

export function closeTab(state: TerminalTabs, id: string): TerminalTabs {
  const index = state.tabs.findIndex((tab) => tab.id === id);
  if (index === -1) return state;
  const tabs = state.tabs.filter((tab) => tab.id !== id);
  if (state.activeId !== id) {
    return { ...state, tabs };
  }
  const fallback = tabs[Math.min(index, tabs.length - 1)] ?? null;
  return { ...state, tabs, activeId: fallback ? fallback.id : null };
}

export function activateTab(state: TerminalTabs, id: string): TerminalTabs {
  if (state.activeId === id) return state;
  if (!state.tabs.some((tab) => tab.id === id)) return state;
  return { ...state, activeId: id };
}

export function replaceTab(
  state: TerminalTabs,
  id: string,
  patch: Partial<Omit<TerminalTab, "id">>,
): TerminalTabs {
  const index = state.tabs.findIndex((tab) => tab.id === id);
  if (index === -1) return state;
  const current = state.tabs[index];
  const next: TerminalTab = { ...current, ...patch };
  if (
    next.title === current.title &&
    next.sessionId === current.sessionId &&
    next.status === current.status &&
    next.exitCode === current.exitCode &&
    next.error === current.error
  ) {
    return state;
  }
  const tabs = [...state.tabs];
  tabs[index] = next;
  return { ...state, tabs };
}

export function sanitizePaste(text: string): string {
  const normalized = text.replace(/\r\n?/g, "\n");
  return Array.from(normalized)
    .filter((character) => {
      const code = character.charCodeAt(0);
      return code === 9 || code === 10 || (code >= 32 && code !== 127);
    })
    .join("");
}

export function isMultilinePaste(text: string): boolean {
  return text.includes("\n");
}
