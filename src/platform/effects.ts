import { useEffect, useRef } from "react";
import { isTauri } from "@tauri-apps/api/core";
import { listen } from "@tauri-apps/api/event";
import type { TerminalEvent } from "./api";
import { decodeTerminalData } from "./terminal";
import { createTerminalBuffer } from "./terminal-buffer";

export type JobEventPayload = {
  jobId: string;
  seq: number;
  event: "started" | "stdout" | "stderr" | "exit";
  stdout: string | null;
  stderr: string | null;
  exit: number | null;
};

type AppShellEffects = {
  theme: "dark" | "light";
  language: "en" | "pt-PT";
  title: string;
  onKeydown: (event: KeyboardEvent) => void;
  boot: () => void;
};

type TerminalSubscriber = (event: TerminalEvent) => void;

const terminalBuffer = createTerminalBuffer();
const terminalSubscribers = new Set<TerminalSubscriber>();
let terminalListener: Promise<unknown> | null = null;

function startTerminalListener(): void {
  if (!isTauri() || terminalListener) return;
  terminalListener = listen<TerminalEvent>("terminal-event", (event) => {
    const payload = event.payload;
    if (payload.kind === "data" && payload.data) {
      try {
        terminalBuffer.push(payload.sessionId, decodeTerminalData(payload.data));
      } catch {
        terminalBuffer.push(payload.sessionId, new Uint8Array());
      }
    }
    if (payload.kind === "exit" || payload.kind === "error") {
      terminalBuffer.clear(payload.sessionId);
    }
    for (const subscriber of terminalSubscribers) subscriber(payload);
  });
}

export function consumeTerminalBuffer(sessionId: string): Uint8Array[] {
  startTerminalListener();
  return terminalBuffer.consume(sessionId);
}

export function useAppShell({ theme, language, title, onKeydown, boot }: AppShellEffects): void {
  const latest = useRef({ onKeydown, boot });
  latest.current = { onKeydown, boot };

  useEffect(() => {
    startTerminalListener();
    function listener(event: KeyboardEvent) {
      latest.current.onKeydown(event);
    }
    window.addEventListener("keydown", listener);
    return () => window.removeEventListener("keydown", listener);
  }, []);

  useEffect(() => {
    document.documentElement.dataset.theme = theme;
  }, [theme]);

  useEffect(() => {
    document.documentElement.lang = language;
  }, [language]);

  useEffect(() => {
    document.title = title;
  }, [title]);

  useEffect(() => {
    latest.current.boot();
  }, []);
}

export function useJobEvents(onEvent: (event: JobEventPayload) => void): void {
  const latest = useRef(onEvent);
  latest.current = onEvent;

  useEffect(() => {
    if (!isTauri()) return;
    const subscription = listen<JobEventPayload>("job-event", (event) => {
      latest.current(event.payload);
    });
    return () => {
      void subscription.then((unlisten) => unlisten());
    };
  }, []);
}

export function useTerminalEvents(onEvent: (event: TerminalEvent) => void): void {
  const latest = useRef(onEvent);
  latest.current = onEvent;

  useEffect(() => {
    if (!isTauri()) return;
    startTerminalListener();
    const subscriber: TerminalSubscriber = (event) => {
      latest.current(event);
    };
    terminalSubscribers.add(subscriber);
    return () => {
      terminalSubscribers.delete(subscriber);
    };
  }, []);
}
