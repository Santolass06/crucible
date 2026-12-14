import { invoke, isTauri } from "@tauri-apps/api/core";
import type { SafetyMode } from "../features/safety/model";

export type AppInfo = {
  name: string;
  version: string;
  license: string;
  arch: string;
  os: string;
  terms_version: string;
};

export type Settings = {
  safety_mode: SafetyMode;
  terms_accepted_version: string | null;
  theme: "dark" | "light";
};

export type ToolReport = {
  id: string;
  binary: string;
  installed: boolean;
  version: string | null;
  required: boolean;
};

export type Adapter = {
  name: string;
  driver: string;
  bus: "usb" | "pci" | "other";
  mac: string;
  modes: string[];
  internal: boolean;
};

export type DoctorReport = {
  tools: ToolReport[];
  adapters: Adapter[];
  helper: boolean;
  disk_free_gb: number;
  stale_netns: boolean;
  notes: string[];
};

const DEMO_TERMS_VERSION = "2026-12-14";

const DEMO_TOOLS: ToolReport[] = [
  { id: "nmap", binary: "/usr/bin/nmap", installed: true, version: "7.95", required: true },
  { id: "aircrack-ng", binary: "/usr/bin/aircrack-ng", installed: true, version: "1.7", required: true },
  { id: "iw", binary: "/usr/bin/iw", installed: true, version: "6.9", required: true },
  { id: "bettercap", binary: "/usr/bin/bettercap", installed: true, version: "2.32.0", required: false },
  { id: "hydra", binary: "/usr/bin/hydra", installed: false, version: null, required: false },
  { id: "hashcat", binary: "/usr/bin/hashcat", installed: false, version: null, required: false },
  { id: "msfconsole", binary: "/opt/metasploit/msfconsole", installed: false, version: null, required: false },
  { id: "searchsploit", binary: "/usr/bin/searchsploit", installed: false, version: null, required: false },
  { id: "reaver", binary: "/usr/bin/reaver", installed: false, version: null, required: false },
  { id: "macchanger", binary: "/usr/bin/macchanger", installed: false, version: null, required: false },
  { id: "nuclei", binary: "/usr/local/bin/nuclei", installed: false, version: null, required: false },
  { id: "cameradar", binary: "/usr/local/bin/cameradar", installed: false, version: null, required: false },
];

const DEMO_ADAPTERS: Adapter[] = [
  {
    name: "wlx-crucible0",
    driver: "mt76x2u",
    bus: "usb",
    mac: "02:00:00:00:00:01",
    modes: ["managed", "monitor", "AP", "IBSS", "mesh", "P2P"],
    internal: false,
  },
  {
    name: "wlo1",
    driver: "rtw89",
    bus: "pci",
    mac: "02:00:00:00:00:02",
    modes: ["managed", "monitor", "AP"],
    internal: true,
  },
];

const demoState: { settings: Settings } = {
  settings: {
    safety_mode: "safe",
    terms_accepted_version: null,
    theme: "dark",
  },
};

function cloneTools(tools: ToolReport[]): ToolReport[] {
  return tools.map((tool) => ({ ...tool }));
}

function cloneAdapters(adapters: Adapter[]): Adapter[] {
  return adapters.map((adapter) => ({ ...adapter, modes: [...adapter.modes] }));
}

export async function appInfo(): Promise<AppInfo> {
  if (!isTauri()) {
    return {
      name: "Crucible",
      version: "0.1.0",
      license: "GPL-3.0",
      arch: "x86_64",
      os: "linux",
      terms_version: DEMO_TERMS_VERSION,
    };
  }
  return invoke<AppInfo>("app_info");
}

export async function getSettings(): Promise<Settings> {
  if (!isTauri()) return { ...demoState.settings };
  return invoke<Settings>("get_settings");
}

export async function setSafetyMode(mode: SafetyMode): Promise<void> {
  if (!isTauri()) {
    demoState.settings.safety_mode = mode;
    return;
  }
  await invoke("set_safety_mode", { mode });
}

export async function acceptTerms(version: string): Promise<void> {
  if (!isTauri()) {
    demoState.settings.terms_accepted_version = version;
    return;
  }
  await invoke("accept_terms", { version });
}

export async function listTools(): Promise<ToolReport[]> {
  if (!isTauri()) return cloneTools(DEMO_TOOLS);
  return invoke<ToolReport[]>("list_tools");
}

export async function listAdapters(): Promise<Adapter[]> {
  if (!isTauri()) return cloneAdapters(DEMO_ADAPTERS);
  return invoke<Adapter[]>("list_adapters");
}

export async function doctor(): Promise<DoctorReport> {
  if (!isTauri()) {
    return {
      tools: cloneTools(DEMO_TOOLS),
      adapters: cloneAdapters(DEMO_ADAPTERS),
      helper: true,
      disk_free_gb: 42.6,
      stale_netns: false,
      notes: [
        "Demo backend: no Tauri runtime detected.",
        "Required binaries are checked before any run.",
        "Adapter inventory is read-only.",
      ],
    };
  }
  return invoke<DoctorReport>("doctor");
}
