import { useRef, useState } from "react";
import {
  bleCancel,
  bleDeviceDetail,
  bleDevices,
  bleFilterCheck,
  bleGattExplore,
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
  loading: boolean;
  busy: boolean;
  gattLoading: boolean;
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
  const [loading, setLoading] = useState(false);
  const [busy, setBusy] = useState(false);
  const [gattLoading, setGattLoading] = useState(false);
  const [error, setError] = useState("");
  const [notice, setNotice] = useState("");
  const selectedDeviceRef = useRef<string | null>(null);

  async function open(projectId?: string) {
    setLoading(true);
    setError("");
    setNotice("");
    try {
      const [statusResult, devicesResult, catalogResult, runsResult] = await Promise.allSettled([
        bleStatus(),
        bleDevices(100),
        bleModelCatalog(),
        bleRuns(projectId, 50),
      ]);
      if (statusResult.status === "fulfilled") setStatus(statusResult.value);
      if (devicesResult.status === "fulfilled") setDevices(devicesResult.value);
      if (catalogResult.status === "fulfilled") setCatalog(catalogResult.value);
      if (runsResult.status === "fulfilled") setRuns(runsResult.value);
      const failure = [statusResult, devicesResult, catalogResult, runsResult].find(
        (result) => result.status === "rejected",
      );
      if (failure && failure.status === "rejected") {
        setError(`BLE setup failed. ${describeError(failure.reason)}`);
      }
    } finally {
      setLoading(false);
    }
  }

  async function refresh(projectId?: string) {
    try {
      const [statusValue, devicesValue, runsValue] = await Promise.all([
        bleStatus(),
        bleDevices(100),
        bleRuns(projectId, 50),
      ]);
      setStatus(statusValue);
      setDevices(devicesValue);
      setRuns(runsValue);
      const selected = selectedDeviceRef.current;
      if (selected) {
        try {
          setDetail(await bleDeviceDetail(selected));
        } catch {
          selectedDeviceRef.current = null;
          setDetail(null);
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
      return;
    }
    await run("BLE device detail", () => bleDeviceDetail(address), setBusy, setDetail);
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
    loading,
    busy,
    gattLoading,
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
    selectRun: setSelectedRun,
    clearMessages: () => {
      setError("");
      setNotice("");
    },
  };
}
