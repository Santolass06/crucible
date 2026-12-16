import { invoke, isTauri } from "@tauri-apps/api/core";

export type BluezAdapterInfo = {
  name: string;
  address: string | null;
  alias: string | null;
  powered: boolean | null;
};

export type BleSimView = {
  sessionId: string;
  mode: string;
  address: string;
  addressType: string;
  modelId: number;
  modelIdHex: string;
  socket: string;
};

export type BleLabView = {
  address: string;
  addressType: string;
  startedAt: number;
  expiresAt: number;
};

export type BleStatusView = {
  available: boolean;
  bluezVersion: string | null;
  adapters: BluezAdapterInfo[];
  bluezError: string | null;
  scanning: boolean;
  scanMode: string | null;
  scanError: string | null;
  scanned: number;
  deviceCount: number;
  simulator: BleSimView | null;
  lab: BleLabView | null;
  operationRunning: boolean;
  operationKind: string | null;
};

export type AccountFilter = {
  hideUi: boolean;
  bytes: number[];
};

export type BatteryData = {
  rawHex: string;
  leftPercent: number;
  leftCharging: boolean;
  rightPercent: number;
  rightCharging: boolean;
  casePercent: number;
  caseCharging: boolean;
};

export type FastPairField = {
  fieldType: number;
  dataHex: string;
};

export type FastPairPayload =
  | { kind: "discoverable"; modelId: number }
  | {
      kind: "versioned";
      versionFlags: number;
      accountFilter: AccountFilter | null;
      salt: number[] | null;
      battery: BatteryData | null;
      modelId: number | null;
      capabilityMap: number | null;
      coordinatedSetHex: string | null;
      unknownFields: FastPairField[];
    }
  | { kind: "malformed"; reason: string; rawHex: string };

export type FastPairModelView = {
  modelId: number;
  modelIdHex: string;
  known: boolean;
  name: string | null;
  vendor: string | null;
  deviceType: string | null;
  features: string[];
  hasPublicKey: boolean;
  publicKeySource: string | null;
  license: string | null;
  source: string | null;
};

export type FastPairModelCatalog = {
  version: string;
  source: string;
  license: string;
  attribution: string;
  keyedModels: number;
  catalogModels: number;
};

export type BleDeviceView = {
  address: string;
  addressType: string;
  name: string | null;
  modelId: number | null;
  modelIdHex: string | null;
  modelName: string | null;
  modelKnown: boolean;
  modelHasPublicKey: boolean;
  firstSeen: number;
  lastSeen: number;
  rssi: number | null;
  txPower: number | null;
  connectable: boolean | null;
  scannable: boolean | null;
  fastPair: FastPairPayload | null;
  uuids: string[];
  serviceData: Record<string, string>;
  manufacturerData: Record<string, string>;
  rawHex: string;
};

export type BleAdvertisementView = {
  id: number;
  address: string;
  ts: number;
  rssi: number | null;
  connectable: boolean | null;
  payloadHash: string;
  fastPair: FastPairPayload | null;
  uuids: string[];
  serviceData: Record<string, string>;
  manufacturerData: Record<string, string>;
  rawHex: string;
};

export type BleDeviceDetailView = {
  device: BleDeviceView;
  advertisements: BleAdvertisementView[];
};

export type StageLog = {
  stage: string;
  detail: string;
};

export type BleRunEvidence = {
  transport: string;
  stages: StageLog[];
  modelId: number | null;
  modelName: string | null;
  modelKeySource: string | null;
  firmware: string | null;
  serviceUuids: string[];
  advertisedPairingMode: boolean;
  pairingModeWarning: boolean;
  kbpRequestBytes: number | null;
  kbpRequestHex: string | null;
  kbpResponseHex: string | null;
  responseKind: string | null;
  providerBrEdrAddress: string | null;
  providerBrEdrMasked: string | null;
  providerSecondAddressMasked: string | null;
  attError: number | null;
  bonded: boolean | null;
  passkeyConfirmed: boolean | null;
  accountKeyWrite: string | null;
  accountKeyPersisted: boolean;
  noKeyMaterialRecorded: boolean;
  elapsedMs: number;
};

export type BleRunView = {
  id: string;
  projectId: string;
  address: string;
  addressMasked: string;
  addressType: string;
  kind: string;
  mode: string;
  verdict: string;
  reason: string;
  evidence: BleRunEvidence;
  adapter: string | null;
  bluezVersion: string | null;
  modelId: number | null;
  modelName: string | null;
  startedAt: number;
  finishedAt: number;
};

export type GattCharacteristicView = {
  uuid: string;
  properties: string[];
  valueHex: string | null;
  valueAscii: string | null;
  readError: string | null;
};

export type GattServiceView = {
  uuid: string;
  primary: boolean;
  characteristics: GattCharacteristicView[];
};

export type GattExploreView = {
  transport: string;
  address: string;
  services: GattServiceView[];
};

export type BleFilterCheckView = {
  matched: boolean;
  filterBytes: number;
  caveat: string;
};

export type BleVerifyRequest = {
  projectId?: string;
  address: string;
  addressType: string;
  kind: "passive" | "probe" | "lab_chain";
  modelId?: number | null;
  advertisedPairingMode?: boolean | null;
  adapter?: string | null;
};

export async function bleStatus(): Promise<BleStatusView> {
  if (!isTauri()) return (await import("./ble-demo")).bleStatus();
  return invoke<BleStatusView>("ble_status");
}

export async function bleScanStart(mode: "fastpair" | "all"): Promise<BleStatusView> {
  if (!isTauri()) return (await import("./ble-demo")).bleScanStart(mode);
  return invoke<BleStatusView>("ble_scan_start", { mode });
}

export async function bleScanStop(): Promise<BleStatusView> {
  if (!isTauri()) return (await import("./ble-demo")).bleScanStop();
  return invoke<BleStatusView>("ble_scan_stop");
}

export async function bleDevices(limit = 100): Promise<BleDeviceView[]> {
  if (!isTauri()) return (await import("./ble-demo")).bleDevices();
  return invoke<BleDeviceView[]>("ble_devices", { limit });
}

export async function bleDeviceDetail(address: string): Promise<BleDeviceDetailView> {
  if (!isTauri()) return (await import("./ble-demo")).bleDeviceDetail(address);
  return invoke<BleDeviceDetailView>("ble_device_detail", { address });
}

export async function blePurgeHistory(): Promise<number> {
  if (!isTauri()) return (await import("./ble-demo")).blePurgeHistory();
  return invoke<number>("ble_purge_history");
}

export async function bleModelLookup(modelId: number): Promise<FastPairModelView> {
  if (!isTauri()) return (await import("./ble-demo")).bleModelLookup(modelId);
  return invoke<FastPairModelView>("ble_model_lookup", { modelId });
}

export async function bleModelSearch(query: string): Promise<FastPairModelView[]> {
  if (!isTauri()) return (await import("./ble-demo")).bleModelSearch(query);
  return invoke<FastPairModelView[]>("ble_model_search", { query });
}

export async function bleModelCatalog(): Promise<FastPairModelCatalog> {
  if (!isTauri()) return (await import("./ble-demo")).bleModelCatalog();
  return invoke<FastPairModelCatalog>("ble_model_catalog");
}

export async function bleFilterCheck(
  accountKeyHex: string,
  saltHex: string,
  filterHex: string,
): Promise<BleFilterCheckView> {
  if (!isTauri()) return (await import("./ble-demo")).bleFilterCheck(accountKeyHex, saltHex, filterHex);
  return invoke<BleFilterCheckView>("ble_filter_check", { accountKeyHex, saltHex, filterHex });
}

export async function bleGattExplore(address: string, adapter?: string | null): Promise<GattExploreView> {
  if (!isTauri()) return (await import("./ble-demo")).bleGattExplore(address);
  return invoke<GattExploreView>("ble_gatt_explore", { address, adapter: adapter ?? null });
}

export async function bleSimGattExplore(simSessionId: string): Promise<GattExploreView> {
  if (!isTauri()) return (await import("./ble-demo")).bleSimGattExplore(simSessionId);
  return invoke<GattExploreView>("ble_sim_gatt_explore", { simSessionId });
}

export async function bleSimStart(mode: string): Promise<BleSimView> {
  if (!isTauri()) return (await import("./ble-demo")).bleSimStart(mode);
  return invoke<BleSimView>("ble_sim_start", { mode });
}

export async function bleSimStop(): Promise<void> {
  if (!isTauri()) return (await import("./ble-demo")).bleSimStop();
  await invoke("ble_sim_stop");
}

export async function bleLabFocus(address: string, addressType: string): Promise<BleLabView> {
  if (!isTauri()) return (await import("./ble-demo")).bleLabFocus(address, addressType);
  return invoke<BleLabView>("ble_lab_focus", { address, addressType });
}

export async function bleLabRelease(): Promise<void> {
  if (!isTauri()) return (await import("./ble-demo")).bleLabRelease();
  await invoke("ble_lab_release");
}

export async function bleCancel(): Promise<void> {
  if (!isTauri()) return (await import("./ble-demo")).bleCancel();
  await invoke("ble_cancel");
}

export async function bleVerify(request: BleVerifyRequest): Promise<BleRunView> {
  if (!isTauri()) return (await import("./ble-demo")).bleVerify(request);
  return invoke<BleRunView>("ble_verify", {
    projectId: request.projectId ?? null,
    address: request.address,
    addressType: request.addressType,
    kind: request.kind,
    modelId: request.modelId ?? null,
    advertisedPairingMode: request.advertisedPairingMode ?? null,
    adapter: request.adapter ?? null,
  });
}

export async function bleSimVerify(
  projectId: string | undefined,
  simSessionId: string,
  kind: "passive" | "probe" | "lab_chain",
): Promise<BleRunView> {
  if (!isTauri()) return (await import("./ble-demo")).bleSimVerify(projectId, simSessionId, kind);
  return invoke<BleRunView>("ble_sim_verify", {
    projectId: projectId ?? null,
    simSessionId,
    kind,
  });
}

export async function bleRuns(projectId?: string, limit = 50): Promise<BleRunView[]> {
  if (!isTauri()) return (await import("./ble-demo")).bleRuns(projectId, limit);
  return invoke<BleRunView[]>("ble_runs", { projectId: projectId ?? null, limit });
}

export type HfpProfileView = {
  name: string;
  description: string;
  available: boolean;
  isAg: boolean;
  active: boolean;
};

export type HfpCardView = {
  name: string;
  address: string;
  addressMasked: string;
  activeProfile: string | null;
  profiles: HfpProfileView[];
  agProfile: string | null;
};

export type HfpSourceView = {
  nodeName: string;
  address: string | null;
  addressMasked: string | null;
  mediaClass: string | null;
  deviceApi: string | null;
  profile: string | null;
  codec: string | null;
  sampleRateHz: number | null;
};

export type HfpDiagnosticsView = {
  pactlAvailable: boolean;
  pwRecordAvailable: boolean;
  pipewireServer: string | null;
  cards: HfpCardView[];
  sources: HfpSourceView[];
  targetAddressMasked: string | null;
  targetCard: string | null;
  targetAgProfile: string | null;
  targetAgActive: boolean;
  targetSourceNode: string | null;
  targetSourceNodeMasked: string | null;
  targetCodec: string | null;
  targetSampleRateHz: number | null;
  verified: boolean;
  verificationError: string | null;
  diagnosticsError: string | null;
  captureSupported: boolean;
};

export type HfpCaptureView = {
  id: string;
  projectId: string;
  addressMasked: string;
  addressType: string;
  sourceNodeMasked: string;
  card: string;
  profile: string;
  codec: string;
  sampleRateHz: number;
  privacyLevel: string;
  keepOnStop: boolean;
  durationS: number;
  startedAt: number;
  expiresAt: number;
};

export type HfpRecordingView = {
  id: string;
  projectId: string;
  address: string;
  addressMasked: string;
  addressType: string;
  fileName: string | null;
  sourceNodeMasked: string;
  card: string;
  profile: string;
  codec: string;
  sampleRateHz: number;
  durationMs: number;
  bytes: number;
  sha256: string;
  kept: boolean;
  deleted: boolean;
  encrypted: boolean;
  privacyLevel: string;
  uploadStatus: string;
  uploadHost: string | null;
  uploadAt: number | null;
  startedAt: number;
  finishedAt: number;
};

export type HfpUploadView = {
  recording: HfpRecordingView;
  uploaded: boolean;
  host: string;
  message: string;
};

export type HfpStateView = {
  active: HfpCaptureView | null;
  last: HfpRecordingView | null;
  error: string | null;
};

export type HfpStartRequest = {
  projectId?: string;
  address: string;
  addressType: string;
  durationS: number;
  keep: boolean;
};

export async function bleHfpDiagnostics(address?: string | null): Promise<HfpDiagnosticsView> {
  if (!isTauri()) return (await import("./ble-demo")).bleHfpDiagnostics(address);
  return invoke<HfpDiagnosticsView>("ble_hfp_diagnostics", { address: address ?? null });
}

export async function bleHfpStart(request: HfpStartRequest): Promise<HfpCaptureView> {
  if (!isTauri()) return (await import("./ble-demo")).bleHfpStart(request);
  return invoke<HfpCaptureView>("ble_hfp_start", {
    projectId: request.projectId ?? null,
    address: request.address,
    addressType: request.addressType,
    durationS: request.durationS,
    keep: request.keep,
  });
}

export async function bleHfpStop(keep: boolean): Promise<HfpRecordingView> {
  if (!isTauri()) return (await import("./ble-demo")).bleHfpStop(keep);
  return invoke<HfpRecordingView>("ble_hfp_stop", { keep });
}

export async function bleHfpState(): Promise<HfpStateView> {
  if (!isTauri()) return (await import("./ble-demo")).bleHfpState();
  return invoke<HfpStateView>("ble_hfp_state");
}

export async function bleHfpRecordings(projectId?: string, limit = 50): Promise<HfpRecordingView[]> {
  if (!isTauri()) return (await import("./ble-demo")).bleHfpRecordings(projectId, limit);
  return invoke<HfpRecordingView[]>("ble_hfp_recordings", { projectId: projectId ?? null, limit });
}

export async function bleHfpDelete(id: string): Promise<HfpRecordingView> {
  if (!isTauri()) return (await import("./ble-demo")).bleHfpDelete(id);
  return invoke<HfpRecordingView>("ble_hfp_delete", { id });
}

export async function bleHfpUpload(
  id: string,
  endpoint: string,
  confirmed: boolean,
): Promise<HfpUploadView> {
  if (!isTauri()) return (await import("./ble-demo")).bleHfpUpload(id, endpoint, confirmed);
  return invoke<HfpUploadView>("ble_hfp_upload", { id, endpoint, confirmed });
}
