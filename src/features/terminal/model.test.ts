import { describe, expect, it } from "vitest";
import {
  activateTab,
  addTab,
  closeTab,
  initialTerminalTabs,
  isMultilinePaste,
  MAX_TERMINAL_TABS,
  replaceTab,
  sanitizePaste,
  type TerminalTabs,
} from "./model";

function fill(count: number): TerminalTabs {
  let state = initialTerminalTabs();
  for (let index = 0; index < count; index += 1) {
    state = addTab(state);
  }
  return state;
}

describe("terminal tab model", () => {
  it("starts with no tabs and no active tab", () => {
    const state = initialTerminalTabs();
    expect(state.tabs).toHaveLength(0);
    expect(state.activeId).toBeNull();
  });

  it("opens a connecting tab and makes it active", () => {
    const state = addTab(initialTerminalTabs());
    expect(state.tabs).toHaveLength(1);
    const [tab] = state.tabs;
    expect(tab.status).toBe("connecting");
    expect(tab.sessionId).toBeNull();
    expect(tab.exitCode).toBeNull();
    expect(tab.error).toBeNull();
    expect(state.activeId).toBe(tab.id);
  });

  it("stops at four tabs", () => {
    const full = fill(MAX_TERMINAL_TABS);
    expect(full.tabs).toHaveLength(MAX_TERMINAL_TABS);
    expect(addTab(full)).toBe(full);
  });

  it("never reuses an id, even after closing tabs", () => {
    const withFour = fill(MAX_TERMINAL_TABS);
    const firstId = withFour.tabs[0].id;
    const afterClose = closeTab(withFour, firstId);
    const afterAdd = addTab(afterClose);
    const ids = afterAdd.tabs.map((tab) => tab.id);
    expect(new Set(ids).size).toBe(ids.length);
    expect(ids).not.toContain(firstId);
    expect(afterAdd.tabs).toHaveLength(MAX_TERMINAL_TABS);
  });

  it("keeps ids unique and active valid across a mixed sequence", () => {
    let state = initialTerminalTabs();
    const closed: string[] = [];
    for (let step = 0; step < 24; step += 1) {
      state = addTab(state);
      const ids = state.tabs.map((tab) => tab.id);
      expect(new Set(ids).size).toBe(ids.length);
      expect(state.tabs.length).toBeLessThanOrEqual(MAX_TERMINAL_TABS);
      for (const id of closed) {
        expect(ids).not.toContain(id);
      }
      if (state.tabs.length > 1 && step % 2 === 1) {
        const victim = state.tabs[0];
        closed.push(victim.id);
        state = closeTab(state, victim.id);
      }
      if (state.activeId !== null) {
        expect(state.tabs.some((tab) => tab.id === state.activeId)).toBe(true);
      }
    }
  });

  it("activates a known tab and ignores an unknown one", () => {
    const state = fill(2);
    const activated = activateTab(state, state.tabs[0].id);
    expect(activated.activeId).toBe(state.tabs[0].id);
    expect(activateTab(state, "missing")).toBe(state);
  });

  it("keeps the active tab when another tab closes", () => {
    const state = fill(3);
    const active = state.activeId;
    const inactive = state.tabs.find((tab) => tab.id !== active);
    expect(inactive).toBeDefined();
    const next = closeTab(state, inactive ? inactive.id : "");
    expect(next.activeId).toBe(active);
  });

  it("falls back to the next tab when the active tab closes", () => {
    const state = fill(3);
    const middle = state.tabs[1];
    const activated = activateTab(state, middle.id);
    const next = closeTab(activated, middle.id);
    expect(next.activeId).toBe(state.tabs[2].id);
  });

  it("falls back to the previous tab when the last active tab closes", () => {
    const state = fill(3);
    const last = state.tabs[2];
    const activated = activateTab(state, last.id);
    const next = closeTab(activated, last.id);
    expect(next.activeId).toBe(state.tabs[1].id);
  });

  it("clears the active tab when the only tab closes", () => {
    const state = fill(1);
    const next = closeTab(state, state.tabs[0].id);
    expect(next.tabs).toHaveLength(0);
    expect(next.activeId).toBeNull();
  });

  it("ignores a close for an unknown tab", () => {
    const state = fill(2);
    expect(closeTab(state, "missing")).toBe(state);
  });

  it("replaces fields without changing the id or other tabs", () => {
    const state = fill(2);
    const target = state.tabs[0];
    const next = replaceTab(state, target.id, {
      sessionId: "session-1",
      status: "running",
    });
    const updated = next.tabs[0];
    expect(updated.id).toBe(target.id);
    expect(updated.sessionId).toBe("session-1");
    expect(updated.status).toBe("running");
    expect(next.tabs[1]).toBe(state.tabs[1]);
    expect(state.tabs[0].sessionId).toBeNull();
  });

  it("records an exit without dropping the tab", () => {
    const state = fill(1);
    const id = state.tabs[0].id;
    const running = replaceTab(state, id, { sessionId: "session-1", status: "running" });
    const exited = replaceTab(running, id, { status: "exited", exitCode: 130 });
    expect(exited.tabs).toHaveLength(1);
    expect(exited.tabs[0].status).toBe("exited");
    expect(exited.tabs[0].exitCode).toBe(130);
  });

  it("returns the same state for an unknown replace or an unchanged patch", () => {
    const state = fill(1);
    expect(replaceTab(state, "missing", { status: "running" })).toBe(state);
    expect(replaceTab(state, state.tabs[0].id, { status: "connecting" })).toBe(state);
  });
});

describe("sanitizePaste", () => {
  it("normalizes newlines and strips terminal control bytes", () => {
    expect(sanitizePaste("one\r\ntwo\u0003\u001b[31m")).toBe("one\ntwo[31m");
    expect(sanitizePaste("tab\tkept\nnewline kept")).toBe("tab\tkept\nnewline kept");
  });

  it("detects multi-line pastes", () => {
    expect(isMultilinePaste("one\ntwo")).toBe(true);
    expect(isMultilinePaste("one")).toBe(false);
  });
});
