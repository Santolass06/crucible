import { useEffect, useRef } from "react";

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
