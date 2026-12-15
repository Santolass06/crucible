import { useRef, useState } from "react";
import {
  crackCancel,
  crackStart,
  handshakeDelete,
  handshakeExport,
  handshakeImport,
  handshakeList,
  handshakeRename,
  handshakeVerify,
  wifiCapture,
  wifiDeauth,
  wifiInventory,
  wifiMac,
  wifiMonitor,
  wifiProbe,
  wifiRecover,
  wifiScan,
  wifiSelectAdapter,
  wifiStart,
  wifiStatus,
  wifiStop,
  wifiWps,
  wordlistDelete,
  wordlistGenerate,
  wordlistImport,
  wordlistList,
  wordlistPreview,
  type CrackResult,
  type HandshakeRecord,
  type WifiAdapter,
  type WifiCaptureResult,
  type WifiCommandResult,
  type WifiInventory,
  type WifiScanResult,
  type WifiSessionView,
  type WordlistPreview,
  type WordlistRecord,
  type WpsRunResult,
} from "../../platform/api";

function describeError(error: unknown): string {
  return error instanceof Error ? error.message : String(error);
}

export type WifiController = {
  inventory: WifiInventory | null;
  session: WifiSessionView | null;
  scan: WifiScanResult | null;
  capture: WifiCaptureResult | null;
  deauthResult: WifiCommandResult | null;
  wpsResult: WpsRunResult | null;
  handshakes: HandshakeRecord[];
  wordlists: WordlistRecord[];
  preview: WordlistPreview | null;
  crackResult: CrackResult | null;
  loading: boolean;
  starting: boolean;
  scanning: boolean;
  probing: boolean;
  capturing: boolean;
  deauthing: boolean;
  wpsing: boolean;
  stopping: boolean;
  recovering: boolean;
  macChanging: boolean;
  importing: boolean;
  cracking: boolean;
  error: string;
  notice: string;
  open: (projectId?: string) => Promise<void>;
  refresh: (projectId?: string) => Promise<void>;
  selectAdapter: (adapter: WifiAdapter, shared: boolean, sharedAck: boolean) => Promise<void>;
  start: () => Promise<void>;
  enableMonitor: (channel: number) => Promise<void>;
  scanNow: (projectId?: string) => Promise<void>;
  probe: () => Promise<void>;
  captureNow: (projectId: string | null, channel: number, bssid: string | null, durationMs: number) => Promise<void>;
  deauth: (projectId: string | null, bssid: string, client: string | null, count: number, broadcast: boolean, channel: number) => Promise<void>;
  runWps: (projectId: string | null, bssid: string, channel: number, durationMs: number) => Promise<void>;
  changeMac: (mac: string) => Promise<void>;
  stop: () => Promise<void>;
  recover: () => Promise<void>;
  clearError: () => void;
  clearNotice: () => void;
  importHandshake: (projectId: string | null, path: string, bssid: string | null, ssid: string | null) => Promise<void>;
  verifyHandshake: (handshakeId: string) => Promise<void>;
  renameHandshake: (handshakeId: string, name: string) => Promise<void>;
  exportHandshake: (handshakeId: string, destination: string) => Promise<void>;
  deleteHandshake: (handshakeId: string) => Promise<void>;
  importWordlist: (path: string, name: string) => Promise<void>;
  generateWordlist: (name: string, seeds: string[], digits: boolean) => Promise<void>;
  previewWordlist: (wordlistId: string) => Promise<void>;
  deleteWordlist: (wordlistId: string) => Promise<void>;
  crack: (handshakeId: string, wordlistId: string, tool: string) => Promise<void>;
  cancelCrack: () => Promise<void>;
  resetResults: () => void;
};

export function useWifi(onJobsChanged?: () => void): WifiController {
  const [inventory, setInventory] = useState<WifiInventory | null>(null);
  const [session, setSession] = useState<WifiSessionView | null>(null);
  const [scan, setScan] = useState<WifiScanResult | null>(null);
  const [capture, setCapture] = useState<WifiCaptureResult | null>(null);
  const [deauthResult, setDeauthResult] = useState<WifiCommandResult | null>(null);
  const [wpsResult, setWpsResult] = useState<WpsRunResult | null>(null);
  const [handshakes, setHandshakes] = useState<HandshakeRecord[]>([]);
  const [wordlists, setWordlists] = useState<WordlistRecord[]>([]);
  const [preview, setPreview] = useState<WordlistPreview | null>(null);
  const [crackResult, setCrackResult] = useState<CrackResult | null>(null);
  const [loading, setLoading] = useState(false);
  const [starting, setStarting] = useState(false);
  const [scanning, setScanning] = useState(false);
  const [probing, setProbing] = useState(false);
  const [capturing, setCapturing] = useState(false);
  const [deauthing, setDeauthing] = useState(false);
  const [wpsing, setWpsing] = useState(false);
  const [stopping, setStopping] = useState(false);
  const [recovering, setRecovering] = useState(false);
  const [macChanging, setMacChanging] = useState(false);
  const [importing, setImporting] = useState(false);
  const [cracking, setCracking] = useState(false);
  const [error, setError] = useState("");
  const [notice, setNotice] = useState("");
  const openSeq = useRef(0);
  const jobsChanged = useRef(onJobsChanged);
  jobsChanged.current = onJobsChanged;

  async function refresh(projectId?: string) {
    const seq = openSeq.current + 1;
    openSeq.current = seq;
    setLoading(true);
    setError("");
    const [inventoryResult, statusResult, handshakesResult, wordlistsResult] = await Promise.allSettled([
      wifiInventory(),
      wifiStatus(),
      handshakeList(projectId),
      wordlistList(),
    ]);
    if (seq !== openSeq.current) return;
    if (inventoryResult.status === "fulfilled") {
      setInventory(inventoryResult.value);
    } else {
      setError(`WiFi inventory failed. ${describeError(inventoryResult.reason)}`);
    }
    if (statusResult.status === "fulfilled") {
      setSession(statusResult.value);
    } else if (inventoryResult.status === "fulfilled") {
      setError(`WiFi status failed. ${describeError(statusResult.reason)}`);
    }
    if (handshakesResult.status === "fulfilled") setHandshakes(handshakesResult.value);
    if (wordlistsResult.status === "fulfilled") setWordlists(wordlistsResult.value);
    setLoading(false);
  }

  async function open(projectId?: string) {
    setScan(null);
    setCapture(null);
    setDeauthResult(null);
    setWpsResult(null);
    setCrackResult(null);
    setPreview(null);
    setDeauthResult(null);
    await refresh(projectId);
  }

  async function refreshInventory() {
    try {
      setInventory(await wifiInventory());
    } catch (caught) {
      setError(`WiFi inventory failed. ${describeError(caught)}`);
    }
  }

  async function refreshHandshakes(projectId?: string) {
    try {
      setHandshakes(await handshakeList(projectId));
    } catch (caught) {
      setError(`Handshake history failed. ${describeError(caught)}`);
    }
  }

  async function run<T>(
    label: string,
    action: () => Promise<T>,
    setBusy: (value: boolean) => void,
    success?: (result: T) => void,
  ): Promise<T | null> {
    setBusy(true);
    setError("");
    setNotice("");
    try {
      const result = await action();
      success?.(result);
      jobsChanged.current?.();
      return result;
    } catch (caught) {
      setError(`${label} failed. ${describeError(caught)}`);
      return null;
    } finally {
      setBusy(false);
    }
  }

  async function selectAdapter(adapter: WifiAdapter, shared: boolean, sharedAck: boolean) {
    const mac = adapter.permanentMac && adapter.permanentMac !== "00:00:00:00:00:00"
      ? adapter.permanentMac
      : adapter.mac;
    await run(
      "Adapter selection",
      () => wifiSelectAdapter(mac, adapter.phy, shared, sharedAck),
      setLoading,
      (value) => {
        setInventory(value);
        setNotice(
          shared
            ? `Shared adapter ${adapter.name} selected. It is not isolated and may disconnect normal connectivity.`
            : `Adapter ${adapter.name} selected for isolated sessions.`,
        );
      },
    );
  }

  async function start() {
    await run("Session start", wifiStart, setStarting, (value) => {
      setSession(value);
      setNotice(value.shared ? "Shared adapter session started; it is not isolated." : "Isolated attack session started.");
      void refreshInventory();
    });
  }

  async function enableMonitor(channel: number) {
    await run("Monitor mode", () => wifiMonitor(channel), setStarting, (value) => {
      setSession(value);
      setNotice(`Monitor mode active on channel ${channel}.`);
      void refreshInventory();
    });
  }

  async function scanNow(projectId?: string) {
    await run("WiFi scan", () => wifiScan(projectId), setScanning, (value) => {
      setScan(value);
      setNotice(`Scan complete: ${value.aps.length} access points.`);
    });
  }

  async function probe() {
    await run("Injection probe", wifiProbe, setProbing, (value) => {
      setSession(value);
      setNotice(value.injectionProven ? "Injection probe passed." : "Injection probe did not prove injection; deauth and WPS stay hidden.");
      void refreshInventory();
    });
  }

  async function captureNow(projectId: string | null, channel: number, bssid: string | null, durationMs: number) {
    setCapturing(true);
    setError("");
    setNotice("");
    setCapture(null);
    try {
      const result = await wifiCapture(projectId, channel, bssid, durationMs);
      setCapture(result);
      setNotice(`Capture stored as ${result.handshake.name} (${result.handshake.status}).`);
      if (projectId) await refreshHandshakes(projectId);
      else await refreshHandshakes();
      jobsChanged.current?.();
    } catch (caught) {
      setError(`Capture failed. ${describeError(caught)}`);
    } finally {
      setCapturing(false);
    }
  }

  async function deauth(
    projectId: string | null,
    bssid: string,
    client: string | null,
    count: number,
    broadcast: boolean,
    channel: number,
  ) {
    await run(
      "Deauth",
      () => wifiDeauth(projectId, bssid, client, count, broadcast, channel),
      setDeauthing,
      (value) => {
        setDeauthResult(value);
        setNotice("Targeted deauth finished.");
      },
    );
  }

  async function runWps(projectId: string | null, bssid: string, channel: number, durationMs: number) {
    await run(
      "WPS exchange",
      () => wifiWps(projectId, bssid, channel, durationMs),
      setWpsing,
      (value) => {
        setWpsResult(value);
        setNotice(`WPS exchange finished: ${value.status}.`);
      },
    );
  }

  async function changeMac(mac: string) {
    await run("MAC change", () => wifiMac(mac), setMacChanging, (value) => {
      setSession(value);
      setNotice("MAC address changed on the attack interface; it will be restored on stop.");
    });
  }

  async function stop() {
    setStopping(true);
    setError("");
    setNotice("");
    try {
      const value = await wifiStop();
      setSession(value);
      setNotice("Session stopped; adapter restored and internal link checked.");
      void refreshInventory();
      jobsChanged.current?.();
    } catch (caught) {
      setError(`Stop failed. ${describeError(caught)}`);
      void refreshInventory();
    } finally {
      setStopping(false);
    }
  }

  async function recover() {
    setRecovering(true);
    setError("");
    setNotice("");
    try {
      const value = await wifiRecover();
      setSession(value);
      setNotice(value.recovered ? "Stale WiFi session recovered and adapter restored." : "No stale WiFi session was found.");
      void refreshInventory();
      jobsChanged.current?.();
    } catch (caught) {
      setError(`Recovery failed. ${describeError(caught)}`);
    } finally {
      setRecovering(false);
    }
  }

  async function importHandshake(projectId: string | null, path: string, bssid: string | null, ssid: string | null) {
    await run(
      "Handshake import",
      () => handshakeImport(projectId, path, bssid, ssid),
      setImporting,
      async (record) => {
        setNotice(`Imported ${record.name} (${record.status}).`);
        await refreshHandshakes(projectId ?? undefined);
      },
    );
  }

  async function verifyHandshake(handshakeId: string) {
    await run(
      "Handshake verification",
      () => handshakeVerify(handshakeId),
      setImporting,
      async (record) => {
        setNotice(`${record.name}: ${record.status} (${record.verifyDetail}).`);
        await refreshHandshakes();
      },
    );
  }

  async function renameHandshake(handshakeId: string, name: string) {
    await run(
      "Handshake rename",
      () => handshakeRename(handshakeId, name),
      setImporting,
      async () => {
        setNotice("Handshake renamed.");
        await refreshHandshakes();
      },
    );
  }

  async function exportHandshake(handshakeId: string, destination: string) {
    await run(
      "Handshake export",
      () => handshakeExport(handshakeId, destination),
      setImporting,
      (path) => setNotice(`Exported handshake to ${path}.`),
    );
  }

  async function deleteHandshake(handshakeId: string) {
    await run(
      "Handshake delete",
      () => handshakeDelete(handshakeId),
      setImporting,
      async () => {
        setNotice("Handshake deleted.");
        await refreshHandshakes();
      },
    );
  }

  async function importWordlist(path: string, name: string) {
    await run(
      "Wordlist import",
      () => wordlistImport(path, name),
      setImporting,
      (record) => {
        setWordlists((current) => [record, ...current]);
        setNotice(`Imported ${record.name} (${record.lineCount} lines).`);
      },
    );
  }

  async function generateWordlist(name: string, seeds: string[], digits: boolean) {
    await run(
      "Wordlist generation",
      () => wordlistGenerate(name, seeds, digits),
      setImporting,
      (record) => {
        setWordlists((current) => [record, ...current]);
        setNotice(`Generated ${record.name} (${record.lineCount} lines).`);
      },
    );
  }

  async function previewWordlist(wordlistId: string) {
    await run("Wordlist preview", () => wordlistPreview(wordlistId, 50), setImporting, (value) => setPreview(value));
  }

  async function deleteWordlist(wordlistId: string) {
    await run(
      "Wordlist delete",
      () => wordlistDelete(wordlistId),
      setImporting,
      () => {
        setWordlists((current) => current.filter((item) => item.id !== wordlistId));
        setPreview((current) => (current?.id === wordlistId ? null : current));
        setNotice("Wordlist deleted.");
      },
    );
  }

  async function crack(handshakeId: string, wordlistId: string, tool: string) {
    setCracking(true);
    setError("");
    setNotice("");
    setCrackResult(null);
    try {
      const result = await crackStart(handshakeId, wordlistId, tool);
      setCrackResult(result);
      setNotice(`Cracking finished: ${result.run.status}.`);
      await refreshHandshakes();
    } catch (caught) {
      setError(`Cracking failed. ${describeError(caught)}`);
      await refreshHandshakes();
    } finally {
      setCracking(false);
    }
  }

  async function cancelCrack() {
    try {
      await crackCancel();
      setNotice("Cancellation requested for the active crack.");
    } catch (caught) {
      setError(`Crack cancellation failed. ${describeError(caught)}`);
    }
  }

  function resetResults() {
    setScan(null);
    setCapture(null);
    setDeauthResult(null);
    setWpsResult(null);
    setCrackResult(null);
  }

  return {
    inventory,
    session,
    scan,
    capture,
    deauthResult,
    wpsResult,
    handshakes,
    wordlists,
    preview,
    crackResult,
    loading,
    starting,
    scanning,
    probing,
    capturing,
    deauthing,
    wpsing,
    stopping,
    recovering,
    macChanging,
    importing,
    cracking,
    error,
    notice,
    open,
    refresh,
    selectAdapter,
    start,
    enableMonitor,
    scanNow,
    probe,
    captureNow,
    deauth,
    runWps,
    changeMac,
    stop,
    recover,
    clearError: () => setError(""),
    clearNotice: () => setNotice(""),
    importHandshake,
    verifyHandshake,
    renameHandshake,
    exportHandshake,
    deleteHandshake,
    importWordlist,
    generateWordlist,
    previewWordlist,
    deleteWordlist,
    crack,
    cancelCrack,
    resetResults,
  };
}
