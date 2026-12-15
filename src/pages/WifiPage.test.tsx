import { fireEvent, render, screen } from "@testing-library/react";
import { describe, expect, it, vi } from "vitest";
import type { WifiController } from "../features/wifi/useWifi";
import type { WifiInventory, WifiSessionView } from "../platform/api";
import { WifiPage } from "./WifiPage";

function inventory(): WifiInventory {
  return {
    adapters: [
      {
        name: "wlan1",
        driver: "mt76x2u",
        bus: "usb",
        mac: "02:00:00:00:00:01",
        permanentMac: "00:c0:ca:00:00:01",
        phy: "phy0",
        usbPath: "usb2/2-1/2-1:1.0",
        modes: ["managed", "monitor"],
        internal: false,
        monitorSupported: true,
        netnsSupported: true,
        rfkillIndex: 2,
        rfkillSoft: false,
        rfkillHard: false,
        eligibleIsolated: true,
        eligibleShared: true,
        reason: null,
      },
      {
        name: "wlo1",
        driver: "rtw89",
        bus: "pci",
        mac: "cc:47:40:5a:00:1a",
        permanentMac: "cc:47:40:5a:00:1a",
        phy: "phy1",
        usbPath: "pci0000:00/0000:02:00.0",
        modes: ["managed", "monitor"],
        internal: true,
        monitorSupported: true,
        netnsSupported: true,
        rfkillIndex: 1,
        rfkillSoft: false,
        rfkillHard: false,
        eligibleIsolated: false,
        eligibleShared: true,
        reason: "internal or default-route adapter: use Shared adapter with explicit opt-in",
      },
    ],
    selection: {
      identity: { mac: "00:c0:ca:00:00:01", phy: "phy0", usbPath: "usb2/2-1/2-1:1.0" },
      shared: false,
      savedAt: 100,
    },
    probe: null,
    helperInstalled: true,
    staleNetns: false,
  };
}

function session(overrides: Partial<WifiSessionView> = {}): WifiSessionView {
  return {
    helperInstalled: true,
    active: true,
    shared: false,
    phase: "monitor",
    adapter: { mac: "00:c0:ca:00:00:01", phy: "phy0", usbPath: "usb2/2-1/2-1:1.0" },
    monitor: true,
    monitorAvailable: true,
    channel: 6,
    injectionProven: false,
    namespaceExists: true,
    stale: false,
    recovered: null,
    internalDefaultIntact: null,
    ...overrides,
  };
}

function controller(overrides: Partial<WifiController> = {}): WifiController {
  return {
    inventory: inventory(),
    session: session(),
    scan: null,
    capture: null,
    deauthResult: null,
    wpsResult: null,
    handshakes: [],
    wordlists: [],
    preview: null,
    crackResult: null,
    loading: false,
    starting: false,
    scanning: false,
    probing: false,
    capturing: false,
    deauthing: false,
    wpsing: false,
    stopping: false,
    recovering: false,
    macChanging: false,
    importing: false,
    cracking: false,
    error: "",
    notice: "",
    open: vi.fn(async () => undefined),
    refresh: vi.fn(async () => undefined),
    selectAdapter: vi.fn(async () => undefined),
    start: vi.fn(async () => undefined),
    enableMonitor: vi.fn(async () => undefined),
    scanNow: vi.fn(async () => undefined),
    probe: vi.fn(async () => undefined),
    captureNow: vi.fn(async () => undefined),
    deauth: vi.fn(async () => undefined),
    runWps: vi.fn(async () => undefined),
    changeMac: vi.fn(async () => undefined),
    stop: vi.fn(async () => undefined),
    recover: vi.fn(async () => undefined),
    clearError: vi.fn(),
    clearNotice: vi.fn(),
    importHandshake: vi.fn(async () => undefined),
    verifyHandshake: vi.fn(async () => undefined),
    renameHandshake: vi.fn(async () => undefined),
    exportHandshake: vi.fn(async () => undefined),
    deleteHandshake: vi.fn(async () => undefined),
    importWordlist: vi.fn(async () => undefined),
    generateWordlist: vi.fn(async () => undefined),
    previewWordlist: vi.fn(async () => undefined),
    deleteWordlist: vi.fn(async () => undefined),
    crack: vi.fn(async () => undefined),
    cancelCrack: vi.fn(async () => undefined),
    resetResults: vi.fn(),
    ...overrides,
  };
}

function renderPage(ctrl: WifiController, safetyMode: "safe" | "intrusive" | "destructive" = "safe") {
  return render(
    <WifiPage
      controller={ctrl}
      safetyMode={safetyMode}
      projectId="scratch"
      projectName="Scratch"
      onBack={() => undefined}
    />,
  );
}

describe("WifiPage capability gating", () => {
  it("shows scan and capture but hides deauth/WPS until injection is proven", () => {
    renderPage(controller({ session: session({ injectionProven: false }) }), "destructive");
    expect(screen.getByRole("button", { name: /Run capture/i })).toBeInTheDocument();
    expect(screen.getByRole("button", { name: /Run injection probe/i })).toBeInTheDocument();
    expect(screen.queryByRole("heading", { name: /Targeted deauth/i })).not.toBeInTheDocument();
    expect(screen.queryByRole("heading", { name: /WPS engine/i })).not.toBeInTheDocument();
  });

  it("requires Destructive Safety Mode before rendering deauth/WPS forms", () => {
    const { unmount } = renderPage(controller({ session: session({ injectionProven: true }) }), "safe");
    expect(screen.getByRole("heading", { name: /Targeted deauth/i })).toBeInTheDocument();
    expect(screen.getByRole("heading", { name: /WPS engine/i })).toBeInTheDocument();
    expect(screen.queryByRole("button", { name: /Run targeted deauth/i })).not.toBeInTheDocument();
    expect(screen.queryByRole("button", { name: /Run WPS exchange/i })).not.toBeInTheDocument();
    unmount();

    renderPage(controller({ session: session({ injectionProven: true }) }), "destructive");
    expect(screen.getByRole("button", { name: /Run targeted deauth/i })).toBeInTheDocument();
    expect(screen.getByRole("button", { name: /Run WPS exchange/i })).toBeInTheDocument();
  });

  it("keeps broadcast deauth off by default and blocks the form without a client", () => {
    const ctrl = controller({ session: session({ injectionProven: true }) });
    renderPage(ctrl, "destructive");
    const broadcast = screen.getByRole("checkbox", { name: /Send broadcast deauth/i });
    expect(broadcast).not.toBeChecked();
    fireEvent.change(document.getElementById("wifi-deauth-bssid") as HTMLInputElement, { target: { value: "02:00:00:00:00:01" } });
    fireEvent.click(screen.getByRole("button", { name: /Run targeted deauth/i }));
    expect(screen.getByRole("alert")).toHaveTextContent(/Broadcast deauth is blocked by default/i);
    expect(ctrl.deauth).not.toHaveBeenCalled();
  });
});

describe("WifiPage adapter and shared mode", () => {
  it("never offers isolated mode for the internal adapter and gates shared mode on acknowledgement", () => {
    renderPage(controller());
    const isolatedButtons = screen.getAllByRole("button", { name: /Use isolated/i });
    expect(isolatedButtons).toHaveLength(1);
    const sharedButtons = screen.getAllByRole("button", { name: /Use shared/i });
    expect(sharedButtons).toHaveLength(2);
    expect(sharedButtons[0]).toBeDisabled();
    fireEvent.click(screen.getByRole("checkbox", { name: /Shared adapter mode is not isolated/i }));
    expect(sharedButtons[0]).toBeEnabled();
  });

  it("shows the shared adapter warning and restores wording without calling it isolated", () => {
    renderPage(controller({ session: session({ shared: true, phase: "isolated", monitor: false }) }), "safe");
    expect(screen.getAllByText(/Shared adapter is not isolated/i).length).toBeGreaterThan(0);
    expect(screen.getByRole("button", { name: /Stop & restore/i })).toBeInTheDocument();
    expect(screen.queryByRole("button", { name: /Run capture/i })).not.toBeInTheDocument();
  });
});
