import type {
  BleDeviceDetailView,
  BleDeviceView,
  BleFilterCheckView,
  BleLabView,
  BleRunEvidence,
  BleRunView,
  BleSimView,
  BleStatusView,
  BleVerifyRequest,
  FastPairModelCatalog,
  FastPairModelView,
  GattExploreView,
  HfpDiagnosticsView,
  HfpRecordingView,
  HfpStartRequest,
  HfpStateView,
  HfpUploadView,
} from "./ble-api";

const FAST_PAIR_UUID = "0000fe2c-0000-1000-8000-00805f9b34fb";

const demo: {
  scanning: boolean;
  scanMode: string | null;
  sim: BleSimView | null;
  lab: BleLabView | null;
  devices: BleDeviceView[];
  runs: BleRunView[];
  sequence: number;
} = {
  scanning: false,
  scanMode: null,
  sim: null,
  lab: null,
  devices: [],
  runs: [],
  sequence: 1,
};

function demoDevice(): BleDeviceView {
  return {
    address: "AA:BB:CC:DD:EE:FF",
    addressType: "random",
    name: "Demo Buds",
    modelId: 1917389,
    modelIdHex: "0x1D41CD",
    modelName: "JBL Clip 5",
    modelKnown: true,
    modelHasPublicKey: true,
    firstSeen: Date.now() - 60_000,
    lastSeen: Date.now(),
    rssi: -48,
    txPower: -4,
    connectable: true,
    scannable: false,
    fastPair: {
      kind: "versioned",
      versionFlags: 0,
      accountFilter: { hideUi: false, bytes: [0x02, 0x0c, 0x80, 0x2a] },
      salt: [0xc7, 0xc8],
      battery: {
        rawHex: "404040",
        leftPercent: 64,
        leftCharging: false,
        rightPercent: 64,
        rightCharging: false,
        casePercent: 64,
        caseCharging: false,
      },
      modelId: null,
      capabilityMap: null,
      coordinatedSetHex: null,
      unknownFields: [],
    },
    uuids: [FAST_PAIR_UUID],
    serviceData: { [FAST_PAIR_UUID]: "0040020c802a21c7c833404040" },
    manufacturerData: {},
    rawHex: "020106050944656d6f",
  };
}

function status(): BleStatusView {
  return {
    available: true,
    bluezVersion: "5.88-demo",
    adapters: [{ name: "hci0", address: "02:00:00:00:00:00", alias: "Demo adapter", powered: true }],
    bluezError: null,
    scanning: demo.scanning,
    scanMode: demo.scanMode,
    scanError: null,
    scanned: demo.scanning ? demo.devices.length : 0,
    deviceCount: demo.devices.length,
    simulator: demo.sim,
    lab: demo.lab,
    operationRunning: false,
    operationKind: null,
  };
}

export async function bleStatus(): Promise<BleStatusView> {
  return status();
}

export async function bleScanStart(mode: "fastpair" | "all"): Promise<BleStatusView> {
  demo.scanning = true;
  demo.scanMode = mode;
  const existing = demo.devices.find((device) => device.address === demoDevice().address);
  if (!existing) demo.devices = [demoDevice(), ...demo.devices];
  return status();
}

export async function bleScanStop(): Promise<BleStatusView> {
  demo.scanning = false;
  return status();
}

export async function bleDevices(): Promise<BleDeviceView[]> {
  return demo.devices.map((device) => ({ ...device }));
}

export async function bleDeviceDetail(address: string): Promise<BleDeviceDetailView> {
  const device = demo.devices.find((item) => item.address === address.toUpperCase()) ?? demoDevice();
  return {
    device: { ...device },
    advertisements: [
      {
        id: 1,
        address: device.address,
        ts: device.lastSeen,
        rssi: device.rssi,
        connectable: device.connectable,
        payloadHash: "a".repeat(64),
        fastPair: device.fastPair,
        uuids: [...device.uuids],
        serviceData: { ...device.serviceData },
        manufacturerData: {},
        rawHex: device.rawHex,
      },
    ],
  };
}

export async function blePurgeHistory(): Promise<number> {
  const count = demo.devices.length;
  demo.devices = [];
  return count;
}

function model(modelId: number): FastPairModelView {
  if (modelId === 1917389) {
    return {
      modelId,
      modelIdHex: "0x1D41CD",
      known: true,
      name: "JBL Clip 5",
      vendor: "Harman International Industries, Inc.",
      deviceType: "SPEAKER",
      features: ["7"],
      hasPublicKey: true,
      publicKeySource: "demo fixture",
      license: "CC-BY-4.0",
      source: "WhisperPair model database (copy in a real build, CC BY 4.0)",
    };
  }
  if (modelId === 0xf00000) {
    return {
      modelId,
      modelIdHex: "0xF00000",
      known: true,
      name: "Bose QuietComfort 35 II",
      vendor: null,
      deviceType: "HEADPHONES",
      features: [],
      hasPublicKey: false,
      publicKeySource: null,
      license: "CC-BY-4.0",
      source: "WhisperPair model ID catalog (CC BY 4.0)",
    };
  }
  return {
    modelId,
    modelIdHex: `0x${modelId.toString(16).toUpperCase().padStart(6, "0")}`,
    known: false,
    name: null,
    vendor: null,
    deviceType: null,
    features: [],
    hasPublicKey: false,
    publicKeySource: null,
    license: null,
    source: null,
  };
}

export async function bleModelLookup(modelId: number): Promise<FastPairModelView> {
  return model(modelId);
}

export async function bleModelSearch(query: string): Promise<FastPairModelView[]> {
  const needle = query.trim().toLowerCase();
  if (!needle) return [];
  return [model(1917389), model(0xf00000)].filter((entry) =>
    `${entry.modelIdHex} ${entry.name ?? ""} ${entry.vendor ?? ""}`.toLowerCase().includes(needle),
  );
}

export async function bleModelCatalog(): Promise<FastPairModelCatalog> {
  return {
    version: "2026.12-demo",
    source: "https://github.com/KULeuven-COSIC/WhisperPair",
    license: "CC-BY-4.0",
    attribution: "Demo fixture of the WhisperPair model database",
    keyedModels: 25,
    catalogModels: 2878,
  };
}

export async function bleFilterCheck(
  accountKeyHex: string,
  saltHex: string,
  filterHex: string,
): Promise<BleFilterCheckView> {
  if (accountKeyHex.length !== 32 || saltHex.length !== 4 || filterHex.length < 2) {
    throw new Error("account key, salt and filter must be valid hex");
  }
  return {
    matched: false,
    filterBytes: filterHex.length / 2,
    caveat:
      "Demo backend result. A Bloom filter match is probabilistic and is not proof of a stored key.",
  };
}

export async function bleGattExplore(_address?: string, _adapter?: string | null): Promise<GattExploreView> {
  void _address;
  void _adapter;
  return {
    transport: "demo",
    address: "AA:BB:CC:DD:EE:FF",
    services: [
      {
        uuid: FAST_PAIR_UUID,
        primary: true,
        characteristics: [
          { uuid: "fe2c1233-8366-4814-8eb0-01de32100bea", properties: ["read"], valueHex: "1d41cd", valueAscii: null, readError: null },
          { uuid: "fe2c1234-8366-4814-8eb0-01de32100bea", properties: ["write", "notify"], valueHex: null, valueAscii: null, readError: null },
        ],
      },
    ],
  };
}

export async function bleSimStart(mode: string): Promise<BleSimView> {
  const sequence = demo.sequence++;
  demo.sim = {
    sessionId: `sim-demo-${sequence}`,
    mode,
    address: "02:AA:BB:CC:DD:01",
    addressType: "public",
    modelId: 0xf0fffe,
    modelIdHex: "0xF0FFFE",
    socket: "127.0.0.1:0",
  };
  return demo.sim;
}

export async function bleSimStop(): Promise<void> {
  demo.sim = null;
}

export async function bleSimGattExplore(_sessionId?: string): Promise<GattExploreView> {
  void _sessionId;
  return bleGattExplore();
}

export async function bleLabFocus(address: string, addressType: string): Promise<BleLabView> {
  const now = Date.now();
  demo.lab = { address, addressType, startedAt: now, expiresAt: now + 600_000 };
  return demo.lab;
}

export async function bleLabRelease(): Promise<void> {
  demo.lab = null;
}

export async function bleCancel(): Promise<void> {
  return undefined;
}

function evidence(transport: string, kind: string, verdict: string): BleRunEvidence {
  return {
    transport,
    stages: [{ stage: "verdict", detail: `Demo backend produced ${verdict} for ${kind}.` }],
    modelId: 1917389,
    modelName: "JBL Clip 5",
    modelKeySource: "demo fixture",
    firmware: "1.2.3-demo",
    serviceUuids: [FAST_PAIR_UUID],
    advertisedPairingMode: false,
    pairingModeWarning: false,
    kbpRequestBytes: kind === "passive" ? null : 80,
    kbpRequestHex: kind === "passive" ? null : "00".repeat(80),
    kbpResponseHex: verdict === "vulnerable" || verdict === "completed" ? "11".repeat(16) : null,
    responseKind: null,
    providerBrEdrAddress: verdict === "vulnerable" ? "02:00:00:00:00:02" : null,
    providerBrEdrMasked: verdict === "vulnerable" ? "02:00:00:**:**:**" : null,
    providerSecondAddressMasked: null,
    attError: verdict === "patched" ? 15 : null,
    bonded: kind === "lab_chain" && verdict === "completed" ? true : null,
    passkeyConfirmed: kind === "lab_chain" && verdict === "completed" ? true : null,
    accountKeyWrite: kind === "lab_chain" && verdict === "completed" ? "accepted" : null,
    accountKeyPersisted: false,
    noKeyMaterialRecorded: true,
    elapsedMs: 12,
  };
}

function makeRun(
  request: { address: string; addressType: string; kind: string; transport: string },
  verdict: string,
  reason: string,
  projectId = "scratch",
): BleRunView {
  const now = Date.now();
  const id = `ble-demo-run-${demo.sequence++}`;
  const run: BleRunView = {
    id,
    projectId,
    address: request.address,
    addressMasked: `${request.address.slice(0, 8)}:**:**:**`,
    addressType: request.addressType,
    kind: request.kind,
    mode: "safe",
    verdict,
    reason,
    evidence: evidence(request.transport, request.kind, verdict),
    adapter: request.transport,
    bluezVersion: null,
    modelId: 1917389,
    modelName: "JBL Clip 5",
    startedAt: now,
    finishedAt: now + 12,
  };
  demo.runs = [run, ...demo.runs];
  return run;
}

export async function bleVerify(request: BleVerifyRequest): Promise<BleRunView> {
  const verdict = request.kind === "passive" ? "evidence" : request.kind === "probe" ? "vulnerable" : "completed";
  return makeRun(
    { ...request, transport: "demo" },
    verdict,
    `Demo backend: ${request.kind} returned ${verdict}.`,
    request.projectId,
  );
}

export async function bleSimVerify(
  projectId: string | undefined,
  _simSessionId: string,
  kind: "passive" | "probe" | "lab_chain",
): Promise<BleRunView> {
  const mode = demo.sim?.mode ?? "vulnerable";
  let verdict = "vulnerable";
  if (kind === "passive") verdict = "evidence";
  else if (kind === "lab_chain") verdict = "completed";
  else if (mode === "patched") verdict = "patched";
  else if (mode === "write_ack_only" || mode === "account_only") verdict = "inconclusive";
  return makeRun(
    { address: demo.sim?.address ?? "02:AA:BB:CC:DD:01", addressType: "public", kind, transport: "simulator" },
    verdict,
    `Demo backend: simulator mode ${mode} returned ${verdict}.`,
    projectId,
  );
}

export async function bleRuns(projectId?: string, limit = 50): Promise<BleRunView[]> {
  return demo.runs.filter((run) => !projectId || run.projectId === projectId).slice(0, limit);
}

const hfpDemo: { active: null | { id: string; address: string; startedAt: number }; recordings: HfpRecordingView[] } = {
  active: null,
  recordings: [],
};

export async function bleHfpDiagnostics(address?: string | null): Promise<HfpDiagnosticsView> {
  const masked = address ? "AA:BB:CC:**:**:**" : null;
  return {
    pactlAvailable: true,
    pwRecordAvailable: true,
    pipewireServer: "Demo PipeWire session",
    cards: [],
    sources: [],
    targetAddressMasked: masked,
    targetCard: null,
    targetAgProfile: null,
    targetAgActive: false,
    targetSourceNode: null,
    targetSourceNodeMasked: null,
    targetCodec: null,
    targetSampleRateHz: null,
    verified: false,
    verificationError: masked
      ? `no verified bluez5 HFP source for ${masked}; refusing to record the host microphone or another source`
      : "no verified bluez5 HFP source; refusing to record the host microphone or another source",
    diagnosticsError: null,
    captureSupported: false,
  };
}

export async function bleHfpStart(request: HfpStartRequest): Promise<never> {
  throw new Error(
    `HFP AG capture for ${request.address} requires a real PipeWire/BlueZ HFP Audio Gateway source`,
  );
}

export async function bleHfpStop(keep: boolean): Promise<HfpRecordingView> {
  void keep;
  throw new Error("no HFP AG capture is running");
}

export async function bleHfpState(): Promise<HfpStateView> {
  return { active: null, last: hfpDemo.recordings[0] ?? null, error: null };
}

export async function bleHfpRecordings(_projectId?: string, limit = 50): Promise<HfpRecordingView[]> {
  return hfpDemo.recordings.slice(0, limit);
}

export async function bleHfpDelete(id: string): Promise<HfpRecordingView> {
  const record = hfpDemo.recordings.find((entry) => entry.id === id);
  if (!record) throw new Error(`unknown HFP recording ${id}`);
  record.fileName = null;
  record.kept = false;
  record.deleted = true;
  return { ...record };
}

export async function bleHfpUpload(id: string, endpoint: string, confirmed: boolean): Promise<HfpUploadView> {
  if (!confirmed || !endpoint.startsWith("https://")) {
    throw new Error("HFP upload requires privacy level C, Destructive mode, HTTPS and explicit confirmation");
  }
  const record = hfpDemo.recordings.find((entry) => entry.id === id);
  if (!record) throw new Error(`unknown HFP recording ${id}`);
  record.uploadStatus = "uploaded";
  record.uploadHost = endpoint.replace("https://", "").split("/")[0] ?? "";
  record.uploadAt = Date.now();
  return { recording: { ...record }, uploaded: true, host: record.uploadHost ?? "", message: `Recording uploaded once to ${record.uploadHost}.` };
}
