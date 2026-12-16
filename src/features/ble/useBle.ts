import { useRef, useState } from "react";
import {
  bleCancel,
  bleDeviceDetail,
  bleDevices,
  bleFilterCheck,
  bleGattExplore,
  bleHfpDelete,
  bleHfpDiagnostics,
  bleHfpRecordings,
  bleHfpStart,
  bleHfpState,
  bleHfpStop,
  bleHfpUpload,
  bleLabFocus,
  bleLabRelease,
  bleModelCatalog,
  bleModelLookup,
  bleModelSearch,
  blePurgeHistory,
  bleRuns,
  bleScanStart,
  bleScanStop,
  bleSimGattExplore,
  bleSimStart,
  bleSimStop,
  bleSimVerify,
  bleStatus,
  bleVerify,
  type BleDeviceDetailView,
  type BleDeviceView,
  type BleFilterCheckView,
  type BleRunView,
  type BleStatusView,
  type BleVerifyRequest,
  type FastPairModelCatalog,
  type FastPairModelView,
  type GattExploreView,
  type HfpDiagnosticsView,
  type HfpRecordingView,
  type HfpStartRequest,
  type HfpStateView,
} from "../../platform/ble-api";
import { verdictLabel } from "./model";

function describeError(error: unknown): string {
  return error instanceof Error ? error.message : String(error);
}

export type BleController = {
  status: BleStatusView | null;
  devices: BleDeviceView[];
  detail: BleDeviceDetailView | null;
  catalog: FastPairModelCatalog | null;
  modelResult: FastPairModelView | null;
  modelResults: FastPairModelView[];
  filterResult: BleFilterCheckView | null;
  gatt: GattExploreView | null;
  runs: BleRunView[];
  selectedRun: BleRunView | null;
  hfpDiagnostics: HfpDiagnosticsView | null;
  hfpState: HfpStateView | null;
  hfpRecordings: HfpRecordingView[];
  loading: boolean;
  busy: boolean;
  gattLoading: boolean;
  hfpBusy: boolean;
  error: string;
  notice: string;
  open: (projectId?: string) => Promise<void>;
  refresh: (projectId?: string) => Promise<void>;
  refreshDevices: () => Promise<void>;
  startScan: (mode: "fastpair" | "all") => Promise<void>;
  stopScan: () => Promise<void>;
  selectDevice: (address: string | null) => Promise<void>;
  purgeHistory: () => Promise<void>;
  lookupModel: (modelId: number) => Promise<void>;
  searchModels: (query: string) => Promise<void>;
  checkFilter: (key: string, salt: string, filter: string) => Promise<void>;
  exploreGatt: (address: string, adapter?: string | null) => Promise<void>;
  exploreSimGatt: (sessionId: string) => Promise<void>;
  startSim: (mode: string) => Promise<void>;
  stopSim: () => Promise<void>;
  focusLab: (address: string, addressType: string) => Promise<void>;
  releaseLab: () => Promise<void>;
  verify: (projectId: string | undefined, request: BleVerifyRequest) => Promise<BleRunView | null>;
  simVerify: (
    projectId: string | undefined,
    sessionId: string,
    kind: "passive" | "probe" | "lab_chain",
  ) => Promise<BleRunView | null>;
  cancelOperation: () => Promise<void>;
  loadHfpDiagnostics: (address?: string | null) => Promise<void>;
  refreshHfp: (projectId?: string) => Promise<void>;
  startHfp: (projectId: string | undefined, request: Omit<HfpStartRequest, "projectId">) => Promise<void>;
  stopHfp: (keep: boolean) => Promise<void>;
  deleteHfp: (projectId: string | undefined, id: string) => Promise<void>;
  uploadHfp: (
    projectId: string | undefined,
    id: string,
    endpoint: string,
    confirmed: boolean,
  ) => Promise<void>;
  selectRun: (run: BleRunView | null) => void;
  clearMessages: () => void;
};

export function useBle(): BleController {
  const [status, setStatus] = useState<BleStatusView | null>(null);
  const [devices, setDevices] = useState<BleDeviceView[]>([]);
  const [detail, setDetail] = useState<BleDeviceDetailView | null>(null);
  const [catalog, setCatalog] = useState<FastPairModelCatalog | null>(null);
  const [modelResult, setModelResult] = useState<FastPairModelView | null>(null);
  const [modelResults, setModelResults] = useState<FastPairModelView[]>([]);
  const [filterResult, setFilterResult] = useState<BleFilterCheckView | null>(null);
  const [gatt, setGatt] = useState<GattExploreView | null>(null);
  const [runs, setRuns] = useState<BleRunView[]>([]);
  const [selectedRun, setSelectedRun] = useState<BleRunView | null>(null);
  const [hfpDiagnostics, setHfpDiagnostics] = useState<HfpDiagnosticsView | null>(null);
  const [hfpState, setHfpState] = useState<HfpStateView | null>(null);
  const [hfpRecordings, setHfpRecordings] = useState<HfpRecordingView[]>([]);
  const [loading, setLoading] = useState(false);
  const [busy, setBusy] = useState(false);
  const [gattLoading, setGattLoading] = useState(false);
  const [hfpBusy, setHfpBusy] = useState(false);
  const [error, setError] = useState("");
  const [notice, setNotice] = useState("");
  const selectedDeviceRef = useRef<string | null>(null);

  async function open(projectId?: string) {
    setLoading(true);
    setError("");
    setNotice("");
    try {
      const [
        statusResult,
        devicesResult,
        catalogResult,
        runsResult,
        hfpDiagnosticsResult,
        hfpStateResult,
        hfpRecordingsResult,
      ] = await Promise.allSettled([
        bleStatus(),
        bleDevices(100),
        bleModelCatalog(),
        bleRuns(projectId, 50),
        bleHfpDiagnostics(null),
        bleHfpState(),
        bleHfpRecordings(projectId, 50),
      ]);
      if (statusResult.status === "fulfilled") setStatus(statusResult.value);
      if (devicesResult.status === "fulfilled") setDevices(devicesResult.value);
      if (catalogResult.status === "fulfilled") setCatalog(catalogResult.value);
      if (runsResult.status === "fulfilled") setRuns(runsResult.value);
      if (hfpDiagnosticsResult.status === "fulfilled") setHfpDiagnostics(hfpDiagnosticsResult.value);
      if (hfpStateResult.status === "fulfilled") setHfpState(hfpStateResult.value);
      if (hfpRecordingsResult.status === "fulfilled") setHfpRecordings(hfpRecordingsResult.value);
      const failure = [
        statusResult,
        devicesResult,
        catalogResult,
        runsResult,
        hfpDiagnosticsResult,
        hfpStateResult,
        hfpRecordingsResult,
      ].find((result) => result.status === "rejected");
      if (failure && failure.status === "rejected") {
        setError(`BLE setup failed. ${describeError(failure.reason)}`);
      }
    } finally {
      setLoading(false);
    }
  }

  async function refresh(projectId?: string) {
    try {
      const [statusValue, devicesValue, runsValue, hfpStateValue, hfpRecordingsValue] =
        await Promise.all([
          bleStatus(),
          bleDevices(100),
          bleRuns(projectId, 50),
          bleHfpState(),
          bleHfpRecordings(projectId, 50),
        ]);
      setStatus(statusValue);
      setDevices(devicesValue);
      setRuns(runsValue);
      setHfpState(hfpStateValue);
      setHfpRecordings(hfpRecordingsValue);
      const selected = selectedDeviceRef.current;
      if (selected) {
        try {
          setDetail(await bleDeviceDetail(selected));
        } catch {
          selectedDeviceRef.current = null;
          setDetail(null);
        }
        try {
          setHfpDiagnostics(await bleHfpDiagnostics(selected));
        } catch {
          setHfpDiagnostics(null);
        }
      } else {
        try {
          setHfpDiagnostics(await bleHfpDiagnostics(null));
        } catch {
          setHfpDiagnostics(null);
        }
      }
    } catch (caught) {
      setError(`BLE refresh failed. ${describeError(caught)}`);
    }
  }

  async function refreshDevices() {
    try {
      const [statusValue, devicesValue] = await Promise.all([bleStatus(), bleDevices(100)]);
      setStatus(statusValue);
      setDevices(devicesValue);
    } catch (caught) {
      setError(`BLE device refresh failed. ${describeError(caught)}`);
    }
  }

  async function run<T>(
    label: string,
    action: () => Promise<T>,
    setBusyFlag: (value: boolean) => void,
    success?: (value: T) => void,
  ): Promise<T | null> {
    setBusyFlag(true);
    setError("");
    try {
      const value = await action();
      success?.(value);
      return value;
    } catch (caught) {
      setError(`${label} failed. ${describeError(caught)}`);
      return null;
    } finally {
      setBusyFlag(false);
    }
  }

  async function startScan(mode: "fastpair" | "all") {
    await run(
      "BLE scan start",
      () => bleScanStart(mode),
      setBusy,
      (value) => {
        setStatus(value);
        setNotice(
          mode === "fastpair"
            ? "Scanning LE advertisements; Fast Pair service data is stored with payload deduplication."
            : "Scanning all LE advertisements. Nearby MAC addresses are stored locally; export and UI use masking.",
        );
      },
    );
  }

  async function stopScan() {
    await run("BLE scan stop", () => bleScanStop(), setBusy, (value) => {
      setStatus(value);
      setNotice(`Scan stopped; ${value.scanned} new advertisement row(s) recorded in the last run.`);
      void bleDevices(100).then(setDevices).catch(() => undefined);
    });
  }

  async function selectDevice(address: string | null) {
    selectedDeviceRef.current = address;
    setGatt(null);
    if (!address) {
      setDetail(null);
      await loadHfpDiagnostics(null);
      return;
    }
    await run("BLE device detail", () => bleDeviceDetail(address), setBusy, setDetail);
    if (selectedDeviceRef.current === address) {
      await loadHfpDiagnostics(address);
    }
  }

  async function loadHfpDiagnostics(address?: string | null) {
    try {
      setHfpDiagnostics(await bleHfpDiagnostics(address ?? null));
    } catch (caught) {
      setError(`HFP diagnostics failed. ${describeError(caught)}`);
    }
  }

  async function refreshHfp(projectId?: string) {
    try {
      const [diagnosticsValue, stateValue, recordingsValue] = await Promise.all([
        bleHfpDiagnostics(selectedDeviceRef.current),
        bleHfpState(),
        bleHfpRecordings(projectId, 50),
      ]);
      setHfpDiagnostics(diagnosticsValue);
      setHfpState(stateValue);
      setHfpRecordings(recordingsValue);
    } catch (caught) {
      setError(`HFP refresh failed. ${describeError(caught)}`);
    }
  }

  async function startHfp(projectId: string | undefined, request: Omit<HfpStartRequest, "projectId">) {
    await run(
      "HFP AG capture start",
      () => bleHfpStart({ ...request, projectId }),
      setHfpBusy,
      (value) => {
        setHfpState((current) => ({
          active: value,
          last: current?.last ?? null,
          error: null,
        }));
        setNotice(
          `HFP AG capture started for ${value.addressMasked} from ${value.sourceNodeMasked} (${value.codec.toUpperCase()} ${value.sampleRateHz} Hz, max ${value.durationS} s). Records are ${request.keep ? "kept" : "deleted"} on stop.`,
        );
      },
    );
  }

  async function stopHfp(keep: boolean) {
    const result = await run(
      "HFP AG capture stop",
      () => bleHfpStop(keep),
      setHfpBusy,
      (value) => {
        setHfpState({ active: null, last: value, error: null });
        setHfpRecordings((current) => [value, ...current.filter((entry) => entry.id !== value.id)].slice(0, 50));
        setNotice(
          value.kept
            ? `HFP capture stopped and kept (${value.bytes} bytes, ${value.encrypted ? "encrypted" : "plain 0600 WAV"}, SHA-256 ${value.sha256.slice(0, 12)}…).`
            : `HFP capture stopped and deleted; metadata and SHA-256 ${value.sha256.slice(0, 12)}… recorded.`,
        );
      },
    );
    if (result) void loadHfpDiagnostics(selectedDeviceRef.current);
  }

  async function deleteHfp(projectId: string | undefined, id: string) {
    await run(
      "HFP recording delete",
      () => bleHfpDelete(id),
      setHfpBusy,
      (value) => {
        setHfpRecordings((current) => current.map((entry) => (entry.id === value.id ? value : entry)));
        setHfpState((current) =>
          current ? { ...current, last: current.last?.id === value.id ? value : current.last } : current,
        );
        setNotice(`HFP recording ${value.id} deleted; metadata and hash remain for audit.`);
      },
    );
    void projectId;
  }

  async function uploadHfp(
    projectId: string | undefined,
    id: string,
    endpoint: string,
    confirmed: boolean,
  ) {
    await run(
      "HFP recording upload",
      () => bleHfpUpload(id, endpoint, confirmed),
      setHfpBusy,
      (value) => {
        setHfpRecordings((current) =>
          current.map((entry) => (entry.id === value.recording.id ? value.recording : entry)),
        );
        setHfpState((current) =>
          current
            ? { ...current, last: current.last?.id === value.recording.id ? value.recording : current.last }
            : current,
        );
        setNotice(`${value.message} Status recorded as ${value.recording.uploadStatus}.`);
      },
    );
    void projectId;
  }

  async function purgeHistory() {
    await run("BLE history purge", () => blePurgeHistory(), setBusy, (removed) => {
      selectedDeviceRef.current = null;
      setDetail(null);
      setDevices([]);
      setGatt(null);
      setNotice(`Purged ${removed} BLE device/advertisement row(s). Verification runs are kept.`);
    });
  }

  async function lookupModel(modelId: number) {
    await run("Fast Pair model lookup", () => bleModelLookup(modelId), setBusy, setModelResult);
  }

  async function searchModels(query: string) {
    await run("Fast Pair model search", () => bleModelSearch(query), setBusy, setModelResults);
  }

  async function checkFilter(key: string, salt: string, filter: string) {
    await run(
      "Account key filter check",
      () => bleFilterCheck(key, salt, filter),
      setBusy,
      setFilterResult,
    );
  }

  async function exploreGatt(address: string, adapter?: string | null) {
    await run("GATT exploration", () => bleGattExplore(address, adapter), setGattLoading, (value) => {
      setGatt(value);
      setNotice(`GATT explorer read ${value.services.length} service(s) over ${value.transport}.`);
    });
  }

  async function exploreSimGatt(sessionId: string) {
    await run("Simulator GATT exploration", () => bleSimGattExplore(sessionId), setGattLoading, (value) => {
      setGatt(value);
      setNotice(`GATT explorer read ${value.services.length} service(s) over ${value.transport}.`);
    });
  }

  async function startSim(mode: string) {
    await run("Fast Pair simulator start", () => bleSimStart(mode), setBusy, (value) => {
      setStatus((current) => (current ? { ...current, simulator: value } : current));
      setNotice(`Simulator running on ${value.socket} in ${value.mode} mode.`);
    });
  }

  async function stopSim() {
    await run("Fast Pair simulator stop", async () => {
      await bleSimStop();
      const next = await bleStatus();
      return next;
    }, setBusy, (value) => {
      setStatus(value);
      setGatt(null);
      setNotice("Simulator stopped and loopback listener closed.");
    });
  }

  async function focusLab(address: string, addressType: string) {
    await run("BLE lab target selection", () => bleLabFocus(address, addressType), setBusy, (value) => {
      setStatus((current) => (current ? { ...current, lab: value } : current));
      setNotice(`Lab session bound to ${value.address} for 10 minutes.`);
    });
  }

  async function releaseLab() {
    await run("BLE lab target release", async () => {
      await bleLabRelease();
      const next = await bleStatus();
      return next;
    }, setBusy, (value) => {
      setStatus(value);
      setNotice("BLE lab target released.");
    });
  }

  async function verify(projectId: string | undefined, request: BleVerifyRequest) {
    const result = await run(
      "BLE verification",
      () => bleVerify({ ...request, projectId }),
      setBusy,
      (value) => {
        setSelectedRun(value);
        setRuns((current) => [value, ...current.filter((run) => run.id !== value.id)].slice(0, 50));
        setNotice(`${verdictLabel(value.verdict)}: ${value.reason}`);
      },
    );
    if (result) void refreshDevices();
    return result;
  }

  async function simVerify(
    projectId: string | undefined,
    sessionId: string,
    kind: "passive" | "probe" | "lab_chain",
  ) {
    const result = await run(
      "Simulator verification",
      () => bleSimVerify(projectId, sessionId, kind),
      setBusy,
      (value) => {
        setSelectedRun(value);
        setRuns((current) => [value, ...current.filter((run) => run.id !== value.id)].slice(0, 50));
        setNotice(`${verdictLabel(value.verdict)}: ${value.reason}`);
      },
    );
    if (result) void refreshDevices();
    return result;
  }

  async function cancelOperation() {
    try {
      await bleCancel();
      setNotice("Cancellation requested for the active BLE operation.");
    } catch (caught) {
      setError(`BLE cancel failed. ${describeError(caught)}`);
    }
  }

  return {
    status,
    devices,
    detail,
    catalog,
    modelResult,
    modelResults,
    filterResult,
    gatt,
    runs,
    selectedRun,
    hfpDiagnostics,
    hfpState,
    hfpRecordings,
    loading,
    busy,
    gattLoading,
    hfpBusy,
    error,
    notice,
    open,
    refresh,
    refreshDevices,
    startScan,
    stopScan,
    selectDevice,
    purgeHistory,
    lookupModel,
    searchModels,
    checkFilter,
    exploreGatt,
    exploreSimGatt,
    startSim,
    stopSim,
    focusLab,
    releaseLab,
    verify,
    simVerify,
    cancelOperation,
    loadHfpDiagnostics,
    refreshHfp,
    startHfp,
    stopHfp,
    deleteHfp,
    uploadHfp,
    selectRun: setSelectedRun,
    clearMessages: () => {
      setError("");
      setNotice("");
    },
  };
}
