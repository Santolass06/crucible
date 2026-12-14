import { useEffect, useRef } from "react";
import { isTauri } from "@tauri-apps/api/core";
import { listen } from "@tauri-apps/api/event";
import type { TerminalEvent } from "./api";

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
  title: string;
  onKeydown: (event: KeyboardEvent) => void;
  boot: () => void;
};

export function useAppShell({ theme, title, onKeydown, boot }: AppShellEffects): void {
  const latest = useRef({ onKeydown, boot });
  latest.current = { onKeydown, boot };

  useEffect(() => {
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
    const subscription = listen<TerminalEvent>("terminal-event", (event) => {
      latest.current(event.payload);
    });
    return () => {
      void subscription.then((unlisten) => unlisten());
    };
  }, []);
}
