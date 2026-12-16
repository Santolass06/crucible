import { useEffect, useRef } from "react";
import { FitAddon } from "@xterm/addon-fit";
import { Terminal, type ITheme } from "@xterm/xterm";
import { consumeTerminalBuffer, useTerminalEvents } from "./effects";
import { decodeTerminalData, terminalClose, terminalResize, terminalWrite } from "./terminal";

export type TerminalHandle = {
  write(data: Uint8Array): void;
  paste(text: string): void;
  focus(): void;
  selection(): string;
  clearSelection(): void;
};

export type TerminalSessionEffects = {
  sessionId: string;
  container: HTMLDivElement | null;
  active: boolean;
  onExit: (code: number) => void;
  onError: (message: string) => void;
  onReady: (handle: TerminalHandle | null) => void;
  onData?: (chunk: Uint8Array) => void;
};

const TERMINAL_THEME: ITheme = {
  background: "#0a0c0f",
  foreground: "#e7e9ed",
  cursor: "#7fa7d9",
  cursorAccent: "#0a0c0f",
  selectionBackground: "#26364b",
  black: "#0f1114",
  red: "#e97c74",
  green: "#7cc48d",
  yellow: "#e7b75f",
  blue: "#7fa7d9",
  magenta: "#b9a0e8",
  cyan: "#79c7d6",
  white: "#e7e9ed",
  brightBlack: "#8a929e",
  brightRed: "#f2a09a",
  brightGreen: "#9bd8a8",
  brightYellow: "#f0cd8a",
  brightBlue: "#93b8e6",
  brightMagenta: "#cdb8f3",
  brightCyan: "#a6e0e8",
  brightWhite: "#ffffff",
};

const MONO_FONT = '"JetBrains Mono", "IBM Plex Mono", ui-monospace, "SFMono-Regular", monospace';

const liveSessions = new Set<string>();

function describeError(error: unknown): string {
  return error instanceof Error ? error.message : String(error);
}

export function useTerminalSession({
  sessionId,
  container,
  active,
  onExit,
  onError,
  onReady,
  onData,
}: TerminalSessionEffects): void {
  const latest = useRef({ onExit, onError, onReady, onData });
  latest.current = { onExit, onError, onReady, onData };
  const terminalRef = useRef<Terminal | null>(null);
  const activeRef = useRef(active);
  activeRef.current = active;
  const pendingRef = useRef<Uint8Array[]>([]);

  useTerminalEvents((event) => {
    if (event.sessionId !== sessionId) return;
    if (event.kind === "data") {
      if (!event.data) return;
      let bytes: Uint8Array;
      try {
        bytes = decodeTerminalData(event.data);
      } catch (error) {
        latest.current.onError(`Terminal output could not be decoded: ${describeError(error)}`);
        return;
      }
      latest.current.onData?.(bytes);
      const terminal = terminalRef.current;
      if (terminal) {
        terminal.write(bytes);
      } else {
        pendingRef.current.push(bytes);
      }
      return;
    }
    if (event.kind === "exit") {
      latest.current.onExit(event.code ?? 0);
      return;
    }
    latest.current.onError(event.message ?? "The shell reported an error.");
  });

  useEffect(() => {
    if (!container) return;
    const host = container;
    const terminal = new Terminal({
      cursorBlink: true,
      fontFamily: MONO_FONT,
      fontSize: 13,
      lineHeight: 1.2,
      scrollback: 5000,
      theme: TERMINAL_THEME,
    });
    const fitAddon = new FitAddon();
    terminal.loadAddon(fitAddon);
    terminal.open(host);
    terminalRef.current = terminal;
    liveSessions.add(sessionId);

    let disposed = false;
    let lastCols = 0;
    let lastRows = 0;

    function fit() {
      if (host.clientWidth === 0 || host.clientHeight === 0) return;
      fitAddon.fit();
      if (terminal.cols === lastCols && terminal.rows === lastRows) return;
      lastCols = terminal.cols;
      lastRows = terminal.rows;
      void terminalResize(sessionId, terminal.cols, terminal.rows).catch((error) => {
        latest.current.onError(`Terminal resize failed: ${describeError(error)}`);
      });
    }

    const buffered = consumeTerminalBuffer(sessionId);
    for (const chunk of buffered) {
      latest.current.onData?.(chunk);
      terminal.write(chunk);
    }
    const pending = pendingRef.current.splice(0, pendingRef.current.length);
    if (buffered.length === 0) {
      for (const chunk of pending) terminal.write(chunk);
    }

    const inputSubscription = terminal.onData((data) => {
      void terminalWrite(sessionId, data).catch((error) => {
        latest.current.onError(`Terminal input failed: ${describeError(error)}`);
      });
    });

    const observer = new ResizeObserver(() => {
      fit();
    });
    observer.observe(host);

    latest.current.onReady({
      write: (data) => {
        if (!disposed) terminal.write(data);
      },
      focus: () => {
        if (!disposed) terminal.focus();
      },
      paste: (text) => {
        if (!disposed) terminal.paste(text);
      },
      selection: () => terminal.getSelection(),
      clearSelection: () => terminal.clearSelection(),
    });

    fit();
    if (activeRef.current) terminal.focus();
    void document.fonts?.ready.then(() => {
      if (!disposed) fit();
    });

    return () => {
      disposed = true;
      latest.current.onReady(null);
      inputSubscription.dispose();
      observer.disconnect();
      terminalRef.current = null;
      fitAddon.dispose();
      terminal.dispose();
      liveSessions.delete(sessionId);
      queueMicrotask(() => {
        if (liveSessions.has(sessionId)) return;
        void terminalClose(sessionId).catch(() => undefined);
      });
    };
  }, [sessionId, container]);

  useEffect(() => {
    if (active) terminalRef.current?.focus();
  }, [active]);
}

export function useAutoOpenTerminal(open: () => void, onUnmount: () => void): void {
  const latest = useRef(open);
  const cleanup = useRef(onUnmount);
  latest.current = open;
  cleanup.current = onUnmount;

  useEffect(() => {
    latest.current();
    return () => {
      cleanup.current();
    };
  }, []);
}
