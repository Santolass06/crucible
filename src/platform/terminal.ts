import { invoke, isTauri } from "@tauri-apps/api/core";

const DESKTOP_ONLY = "The terminal needs the desktop build. Run npm run tauri dev.";

function requireDesktop(): void {
  if (!isTauri()) throw new Error(DESKTOP_ONLY);
}

export async function terminalOpen(cols: number, rows: number): Promise<string> {
  requireDesktop();
  return invoke<string>("terminal_open", { cols, rows });
}

export async function msfConsoleOpen(
  profile: "normal" | "lab",
  cols: number,
  rows: number,
): Promise<string> {
  requireDesktop();
  return invoke<string>("msf_console_open", { profile, cols, rows });
}

export async function labShellOpen(sessionId: string, cols: number, rows: number): Promise<string> {
  requireDesktop();
  return invoke<string>("lab_shell_open", { sessionId, cols, rows });
}

export async function terminalWrite(sessionId: string, data: string): Promise<void> {
  requireDesktop();
  await invoke("terminal_write", { sessionId, data });
}

export async function terminalResize(sessionId: string, cols: number, rows: number): Promise<void> {
  requireDesktop();
  await invoke("terminal_resize", { sessionId, cols, rows });
}

export async function terminalClose(sessionId: string): Promise<void> {
  requireDesktop();
  await invoke("terminal_close", { sessionId });
}

export function decodeTerminalData(encoded: string): Uint8Array {
  const binary = atob(encoded);
  const bytes = new Uint8Array(binary.length);
  for (let index = 0; index < binary.length; index += 1) {
    bytes[index] = binary.charCodeAt(index);
  }
  return bytes;
}
