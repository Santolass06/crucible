import { fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import { describe, expect, it, vi } from "vitest";
import type { BleController } from "../features/ble/useBle";
import type {
  BleDeviceDetailView,
  BleDeviceView,
  BleRunView,
  BleStatusView,
  HfpDiagnosticsView,
  HfpRecordingView,
  HfpStateView,
} from "../platform/ble-api";
import { BlePage } from "./BlePage";

function status(overrides: Partial<BleStatusView> = {}): BleStatusView {
  return {
    available: true,
    bluezVersion: "5.88",
    adapters: [{ name: "hci0", address: "02:00:00:00:00:00", alias: "hci0", powered: true }],
    bluezError: null,
    scanning: false,
    scanMode: null,
    scanError: null,
    scanned: 0,
    deviceCount: 1,
    simulator: null,
    lab: null,
    operationRunning: false,
    operationKind: null,
    ...overrides,
  };
}

function device(overrides: Partial<BleDeviceView> = {}): BleDeviceView {
  return {
    address: "AA:BB:CC:DD:EE:FF",
    addressType: "random",
    name: "Demo Buds",
    modelId: 1917389,
    modelIdHex: "0x1D41CD",
    modelName: "JBL Clip 5",
    modelKnown: true,
    modelHasPublicKey: true,
    firstSeen: 1000,
    lastSeen: 2000,
    rssi: -48,
    txPower: -4,
    connectable: true,
    scannable: false,
    fastPair: {
      kind: "versioned",
      versionFlags: 0,
      accountFilter: { hideUi: false, bytes: [2, 12, 128, 42] },
      salt: [0xc7, 0xc8],
      battery: null,
      modelId: null,
      capabilityMap: null,
      coordinatedSetHex: null,
      unknownFields: [],
    },
    uuids: ["0000fe2c-0000-1000-8000-00805f9b34fb"],
    serviceData: { "0000fe2c-0000-1000-8000-00805f9b34fb": "0040020c802a21c7c8" },
    manufacturerData: {},
    rawHex: "020106",
    ...overrides,
  };
}

function detail(overrides: Partial<BleDeviceDetailView> = {}): BleDeviceDetailView {
  const entry = device();
  return {
    device: entry,
    advertisements: [
      {
        id: 1,
        address: entry.address,
        ts: 2000,
        rssi: -48,
        connectable: true,
        payloadHash: "abcdef1234567890",
        fastPair: entry.fastPair,
        uuids: entry.uuids,
        serviceData: entry.serviceData,
        manufacturerData: {},
        rawHex: "020106",
      },
    ],
    ...overrides,
  };
}

function run(overrides: Partial<BleRunView> = {}): BleRunView {
  return {
    id: "ble-run-1",
    projectId: "scratch",
    address: "AA:BB:CC:DD:EE:FF",
    addressMasked: "AA:BB:CC:**:**:**",
    addressType: "random",
    kind: "probe",
    mode: "intrusive",
    verdict: "vulnerable",
    reason: "provider accepted a public-key initial KBP request outside pairing mode",
    evidence: {
      transport: "bluez",
      stages: [
        { stage: "connect", detail: "connected" },
        { stage: "kbp_write", detail: "80-byte initial KBP request written" },
      ],
      modelId: 1917389,
      modelName: "JBL Clip 5",
      modelKeySource: "embedded model database",
      firmware: "1.2.3",
      serviceUuids: ["0000fe2c-0000-1000-8000-00805f9b34fb"],
      advertisedPairingMode: false,
      pairingModeWarning: false,
      kbpRequestBytes: 80,
      kbpRequestHex: "aa".repeat(80),
      kbpResponseHex: "bb".repeat(16),
      responseKind: "basic",
      providerBrEdrAddress: "02:00:00:00:00:02",
      providerBrEdrMasked: "02:00:00:**:**:**",
      providerSecondAddressMasked: null,
      attError: null,
      bonded: null,
      passkeyConfirmed: null,
      accountKeyWrite: null,
      accountKeyPersisted: false,
      noKeyMaterialRecorded: true,
      elapsedMs: 42,
    },
    adapter: "hci0",
    bluezVersion: "5.88",
    modelId: 1917389,
    modelName: "JBL Clip 5",
    startedAt: 1000,
    finishedAt: 1042,
    ...overrides,
  };
}

function hfpDiagnostics(overrides: Partial<HfpDiagnosticsView> = {}): HfpDiagnosticsView {
  return {
    pactlAvailable: true,
    pwRecordAvailable: true,
    pipewireServer: "PulseAudio (on PipeWire 1.6.12)",
    cards: [
      {
        name: "bluez_card.AA_BB_CC_DD_EE_FF",
        address: "AA:BB:CC:DD:EE:FF",
        addressMasked: "AA:BB:CC:**:**:**",
        activeProfile: "headset-audio-gateway",
        profiles: [
          { name: "headset-audio-gateway", description: "Headset Audio Gateway", available: true, isAg: true, active: true },
        ],
        agProfile: "headset-audio-gateway",
      },
    ],
    sources: [],
    targetAddressMasked: "AA:BB:CC:**:**:**",
    targetCard: "bluez_card.AA_BB_CC_**_**_**",
    targetAgProfile: "headset-audio-gateway",
    targetAgActive: true,
    targetSourceNode: "bluez_input.AA_BB_CC_DD_EE_FF.0",
    targetSourceNodeMasked: "bluez_input.AA_BB_CC_**_**_**.0",
    targetCodec: "msbc",
    targetSampleRateHz: 16000,
    verified: true,
    verificationError: null,
    diagnosticsError: null,
    captureSupported: true,
    ...overrides,
  };
}

function hfpRecording(overrides: Partial<HfpRecordingView> = {}): HfpRecordingView {
  return {
    id: "hfp-1",
    projectId: "scratch",
    address: "AA:BB:CC:DD:EE:FF",
    addressMasked: "AA:BB:CC:**:**:**",
    addressType: "random",
    fileName: "hfp-1.cruhfp",
    sourceNodeMasked: "bluez_input.AA_BB_CC_**_**_**.0",
    card: "bluez_card.AA_BB_CC_**_**_**",
    profile: "headset-audio-gateway",
    codec: "msbc",
    sampleRateHz: 16000,
    durationMs: 5000,
    bytes: 160044,
    sha256: "ab".repeat(32),
    kept: true,
    deleted: false,
    encrypted: true,
    privacyLevel: "b",
    uploadStatus: "none",
    uploadHost: null,
    uploadAt: null,
    startedAt: 1000,
    finishedAt: 6000,
    ...overrides,
  };
}

function controller(overrides: Partial<BleController> = {}): BleController {
  return {
    status: status(),
    devices: [device()],
    detail: detail(),
    catalog: {
      version: "2026.12",
      source: "https://github.com/KULeuven-COSIC/WhisperPair",
      license: "CC-BY-4.0",
      attribution: "KU Leuven WhisperPair",
      keyedModels: 25,
      catalogModels: 2878,
    },
    modelResult: null,
    modelResults: [],
    filterResult: null,
    gatt: null,
    runs: [run()],
    selectedRun: null,
    hfpDiagnostics: null,
    hfpState: null,
    hfpRecordings: [],
    loading: false,
    busy: false,
    gattLoading: false,
    hfpBusy: false,
    error: "",
    notice: "",
    open: vi.fn(async () => undefined),
    refresh: vi.fn(async () => undefined),
    refreshDevices: vi.fn(async () => undefined),
    startScan: vi.fn(async () => undefined),
    stopScan: vi.fn(async () => undefined),
    selectDevice: vi.fn(async () => undefined),
    purgeHistory: vi.fn(async () => undefined),
    lookupModel: vi.fn(async () => undefined),
    searchModels: vi.fn(async () => undefined),
    checkFilter: vi.fn(async () => undefined),
    exploreGatt: vi.fn(async () => undefined),
    exploreSimGatt: vi.fn(async () => undefined),
    startSim: vi.fn(async () => undefined),
    stopSim: vi.fn(async () => undefined),
    focusLab: vi.fn(async () => undefined),
    releaseLab: vi.fn(async () => undefined),
    verify: vi.fn(async () => run()),
    simVerify: vi.fn(async () => run()),
    cancelOperation: vi.fn(async () => undefined),
    loadHfpDiagnostics: vi.fn(async () => undefined),
    refreshHfp: vi.fn(async () => undefined),
    startHfp: vi.fn(async () => undefined),
    stopHfp: vi.fn(async () => undefined),
    deleteHfp: vi.fn(async () => undefined),
    uploadHfp: vi.fn(async () => undefined),
    selectRun: vi.fn(),
    clearMessages: vi.fn(),
    ...overrides,
  };
}

function renderPage(
  ctrl: BleController,
  safetyMode: "safe" | "intrusive" | "destructive" = "safe",
  blePrivacy: "a" | "b" | "c" = "a",
) {
  return render(
    <BlePage
      controller={ctrl}
      safetyMode={safetyMode}
      blePrivacy={blePrivacy}
      projectId="scratch"
      projectName="Scratch"
      onBack={() => undefined}
    />,
  );
}

describe("BlePage scanning and device UI", () => {
  it("requires an explicit privacy acknowledgement before an all-BLE scan", async () => {
    const ctrl = controller();
    renderPage(ctrl);
    expect(screen.getByText(/Fast Pair only/)).toBeInTheDocument();
    fireEvent.click(screen.getByRole("radio", { name: /All BLE advertisements/i }));
    fireEvent.click(screen.getByRole("button", { name: /Start scan/i }));
    expect(screen.getByRole("alert")).toHaveTextContent(/All-BLE scan requires the privacy acknowledgement/i);
    expect(ctrl.startScan).not.toHaveBeenCalled();
    fireEvent.click(screen.getByRole("checkbox", { name: /I understand all nearby BLE addresses/i }));
    fireEvent.click(screen.getByRole("button", { name: /Start scan/i }));
    await waitFor(() => expect(ctrl.startScan).toHaveBeenCalledWith("all"));
  });

  it("defaults to Fast Pair scan and shows masked addresses and model metadata", async () => {
    const ctrl = controller();
    renderPage(ctrl);
    fireEvent.click(screen.getByRole("button", { name: /Start scan/i }));
    await waitFor(() => expect(ctrl.startScan).toHaveBeenCalledWith("fastpair"));
    expect(screen.getAllByText("AA:BB:CC:**:**:**").length).toBeGreaterThan(0);
    expect(screen.queryByText("AA:BB:CC:DD:EE:FF")).not.toBeInTheDocument();
    expect(screen.getAllByText("0x1D41CD").length).toBeGreaterThan(0);
    expect(screen.getAllByText("JBL Clip 5").length).toBeGreaterThan(0);
    expect(screen.getByText("Account data")).toBeInTheDocument();
    fireEvent.click(screen.getByRole("button", { name: /Inspect/i }));
    await waitFor(() => expect(ctrl.selectDevice).toHaveBeenCalledWith("AA:BB:CC:DD:EE:FF"));
    fireEvent.click(screen.getByRole("button", { name: /Purge BLE history/i }));
    await waitFor(() => expect(ctrl.purgeHistory).toHaveBeenCalled());
  });

  it("explores GATT and renders service/characteristic values", async () => {
    const gatt = {
      transport: "simulator",
      address: "AA:BB:CC:DD:EE:FF",
      services: [
        {
          uuid: "0000fe2c-0000-1000-8000-00805f9b34fb",
          primary: true,
          characteristics: [
            { uuid: "fe2c1233-8366-4814-8eb0-01de32100bea", properties: ["read"], valueHex: "1d41cd", valueAscii: null, readError: null },
            { uuid: "fe2c1234-8366-4814-8eb0-01de32100bea", properties: ["write", "notify"], valueHex: null, valueAscii: null, readError: "not permitted" },
          ],
        },
      ],
    };
    const ctrl = controller({ gatt });
    renderPage(ctrl);
    fireEvent.click(screen.getByRole("button", { name: /Explore GATT/i }));
    await waitFor(() => expect(ctrl.exploreGatt).toHaveBeenCalledWith("AA:BB:CC:DD:EE:FF", "hci0"));
    expect(screen.getByText("fe2c1233-8366-4814-8eb0-01de32100bea")).toBeInTheDocument();
    expect(screen.getByText("1d41cd")).toBeInTheDocument();
    expect(screen.getByText(/Read failed: not permitted/)).toBeInTheDocument();
  });
});

describe("BlePage WhisperPair Safety Mode gating", () => {
  it("allows passive verification but blocks the active KBP probe and hides the lab chain in Safe mode", () => {
    const ctrl = controller();
    renderPage(ctrl, "safe");
    expect(screen.getByRole("button", { name: /Run passive verification/i })).toBeEnabled();
    expect(screen.getByRole("button", { name: /Run active KBP probe/i })).toBeDisabled();
    expect(screen.getAllByText(/Blocked in Safe mode/i).length).toBeGreaterThan(0);
    expect(screen.queryByRole("button", { name: /Run lab chain/i })).not.toBeInTheDocument();
    expect(screen.getByText(/The lab chain requires Destructive Safety Mode/i)).toBeInTheDocument();
    fireEvent.click(screen.getByRole("button", { name: /Run passive verification/i }));
    return waitFor(() => expect(ctrl.verify).toHaveBeenCalledWith("scratch", expect.objectContaining({ kind: "passive" })));
  });

  it("enables the active probe in Intrusive mode and still blocks the lab chain", () => {
    const ctrl = controller();
    renderPage(ctrl, "intrusive");
    const probe = screen.getByRole("button", { name: /Run active KBP probe/i });
    expect(probe).toBeEnabled();
    expect(screen.queryByRole("button", { name: /Run lab chain/i })).not.toBeInTheDocument();
    fireEvent.click(probe);
    return waitFor(() => expect(ctrl.verify).toHaveBeenCalledWith("scratch", expect.objectContaining({ kind: "probe" })));
  });

  it("requires Destructive mode and a bound lab target before the lab chain", async () => {
    const noFocus = controller();
    const { unmount } = renderPage(noFocus, "destructive");
    expect(screen.getByRole("button", { name: /Use as lab target/i })).toBeInTheDocument();
    expect(screen.getByRole("button", { name: /Run lab chain/i })).toBeDisabled();
    expect(screen.getByText(/Bind this device as the single BLE lab target first/i)).toBeInTheDocument();
    fireEvent.click(screen.getByRole("button", { name: /Use as lab target/i }));
    await waitFor(() => expect(noFocus.focusLab).toHaveBeenCalledWith("AA:BB:CC:DD:EE:FF", "random"));
    unmount();

    const focused = controller({
      status: status({
        lab: {
          address: "AA:BB:CC:DD:EE:FF",
          addressType: "random",
          startedAt: 1000,
          expiresAt: 601000,
        },
      }),
    });
    renderPage(focused, "destructive");
    const chain = screen.getByRole("button", { name: /Run lab chain/i });
    expect(chain).toBeEnabled();
    fireEvent.click(chain);
    await waitFor(() =>
      expect(focused.verify).toHaveBeenCalledWith("scratch", expect.objectContaining({ kind: "lab_chain" })),
    );
    fireEvent.click(screen.getByRole("button", { name: /Release lab target/i }));
    await waitFor(() => expect(focused.releaseLab).toHaveBeenCalled());
  });

  it("disables the probe and fails closed when the model public key is unavailable", () => {
    const missingKey = device({
      modelId: 0xf00000,
      modelIdHex: "0xF00000",
      modelName: "Bose QuietComfort 35 II",
      modelHasPublicKey: false,
    });
    const ctrl = controller({ devices: [missingKey], detail: detail({ device: missingKey }) });
    renderPage(ctrl, "intrusive");
    expect(screen.getByRole("button", { name: /Run active KBP probe/i })).toBeDisabled();
    expect(screen.getByText(/Model public key unavailable for 0xF00000/i)).toBeInTheDocument();
  });
});

describe("BlePage simulator, model DB and evidence", () => {
  const sim = {
    sessionId: "sim-1",
    mode: "requires_bond",
    address: "02:AA:BB:CC:DD:01",
    addressType: "public",
    modelId: 0xf0fffe,
    modelIdHex: "0xF0FFFE",
    socket: "127.0.0.1:41234",
  };

  it("starts the loopback simulator and gates simulator verification by Safety Mode and lab focus", async () => {
    const ctrl = controller({ status: status({ simulator: null }) });
    const { unmount } = renderPage(ctrl, "safe");
    fireEvent.change(screen.getByLabelText("Simulator mode"), { target: { value: "patched" } });
    fireEvent.click(screen.getByRole("button", { name: /Start simulator/i }));
    await waitFor(() => expect(ctrl.startSim).toHaveBeenCalledWith("patched"));
    unmount();

    const safeSim = controller({ status: status({ simulator: sim }) });
    const safeRender = renderPage(safeSim, "safe");
    expect(safeRender.getByRole("button", { name: /Simulator KBP probe/i })).toBeDisabled();
    expect(safeRender.getByRole("button", { name: /Simulator lab chain/i })).toBeDisabled();
    expect(safeRender.queryByRole("button", { name: /Use simulator as lab target/i })).not.toBeInTheDocument();
    safeRender.unmount();

    const intrusiveSim = controller({ status: status({ simulator: sim }) });
    const intrusiveRender = renderPage(intrusiveSim, "intrusive");
    expect(intrusiveRender.getByRole("button", { name: /Simulator KBP probe/i })).toBeEnabled();
    expect(intrusiveRender.getByRole("button", { name: /Simulator lab chain/i })).toBeDisabled();
    fireEvent.click(intrusiveRender.getByRole("button", { name: /Simulator KBP probe/i }));
    await waitFor(() => expect(intrusiveSim.simVerify).toHaveBeenCalledWith("scratch", "sim-1", "probe"));
    intrusiveRender.unmount();

    const focusedSim = controller({
      status: status({
        simulator: sim,
        lab: { address: sim.address, addressType: "public", startedAt: 1, expiresAt: 600001 },
      }),
    });
    const destructiveRender = renderPage(focusedSim, "destructive");
    const chain = destructiveRender.getByRole("button", { name: /Simulator lab chain/i });
    expect(chain).toBeEnabled();
    fireEvent.click(chain);
    await waitFor(() => expect(focusedSim.simVerify).toHaveBeenCalledWith("scratch", "sim-1", "lab_chain"));
    fireEvent.click(destructiveRender.getByRole("button", { name: /Explore simulator GATT/i }));
    await waitFor(() => expect(focusedSim.exploreSimGatt).toHaveBeenCalledWith("sim-1"));
    fireEvent.click(destructiveRender.getByRole("button", { name: /Stop simulator/i }));
    await waitFor(() => expect(focusedSim.stopSim).toHaveBeenCalled());
    destructiveRender.unmount();

    const unfocused = controller({ status: status({ simulator: sim }) });
    renderPage(unfocused, "destructive");
    expect(screen.getByRole("button", { name: /Simulator lab chain/i })).toBeDisabled();
    fireEvent.click(screen.getByRole("button", { name: /Use simulator as lab target/i }));
    await waitFor(() => expect(unfocused.focusLab).toHaveBeenCalledWith(sim.address, "public"));
  });

  it("looks up models, searches the catalog and validates the account-key filter form", async () => {
    const ctrl = controller({ modelResult: { modelId: 0xf00000, modelIdHex: "0xF00000", known: true, name: "Bose QuietComfort 35 II", vendor: null, deviceType: "HEADPHONES", features: [], hasPublicKey: false, publicKeySource: null, license: "CC-BY-4.0", source: "catalog" } });
    renderPage(ctrl);
    fireEvent.change(screen.getByLabelText("Model ID"), { target: { value: "0x1D41CD" } });
    fireEvent.click(screen.getByRole("button", { name: /Look up model/i }));
    await waitFor(() => expect(ctrl.lookupModel).toHaveBeenCalledWith(1917389));
    fireEvent.change(screen.getByLabelText("Model ID"), { target: { value: "nonsense" } });
    fireEvent.click(screen.getByRole("button", { name: /Look up model/i }));
    expect(screen.getByRole("alert")).toHaveTextContent(/Model ID must be decimal/i);
    expect(ctrl.lookupModel).toHaveBeenCalledTimes(1);
    expect(screen.getByText(/Model public key unavailable; active probe fails closed/i)).toBeInTheDocument();

    fireEvent.change(screen.getByLabelText("Search catalog"), { target: { value: "Sony" } });
    fireEvent.click(screen.getByRole("button", { name: /^Search$/i }));
    await waitFor(() => expect(ctrl.searchModels).toHaveBeenCalledWith("Sony"));

    fireEvent.change(screen.getByLabelText("Account key (16 bytes hex)"), { target: { value: "11223344556677889900aabbccddeeff" } });
    fireEvent.change(screen.getByLabelText("Salt (2 bytes hex)"), { target: { value: "c7c8" } });
    fireEvent.change(screen.getByLabelText("Filter bytes (hex)"), { target: { value: "020c802a" } });
    fireEvent.click(screen.getByRole("button", { name: /Check filter/i }));
    await waitFor(() => expect(ctrl.checkFilter).toHaveBeenCalledWith("11223344556677889900aabbccddeeff", "c7c8", "020c802a"));

    fireEvent.change(screen.getByLabelText("Salt (2 bytes hex)"), { target: { value: "c7" } });
    fireEvent.click(screen.getByRole("button", { name: /Check filter/i }));
    expect(screen.getByRole("alert")).toHaveTextContent(/Salt must be 2 bytes/i);
    expect(ctrl.checkFilter).toHaveBeenCalledTimes(1);
  });

  it("shows masked run evidence and never claims account keys are stored", () => {
    const selected = run({
      kind: "lab_chain",
      verdict: "completed",
      mode: "destructive",
      evidence: {
        ...run().evidence,
        stages: [
          ...run().evidence.stages,
          { stage: "account_key", detail: "one account-key write accepted; key discarded in memory" },
        ],
        bonded: true,
        passkeyConfirmed: true,
        accountKeyWrite: "accepted",
        accountKeyPersisted: false,
      },
    });
    const ctrl = controller({ runs: [selected], selectedRun: selected });
    renderPage(ctrl, "destructive");
    const evidence = screen.getByRole("article", { name: /Selected BLE run evidence/i });
    expect(within(evidence).getByText("Chain completed")).toBeInTheDocument();
    expect(within(evidence).getByText(/never · no key material in records/i)).toBeInTheDocument();
    expect(within(evidence).getByText("02:00:00:**:**:**")).toBeInTheDocument();
    expect(screen.queryByText("02:00:00:00:00:02")).not.toBeInTheDocument();
    expect(within(evidence).getByText("account_key")).toBeInTheDocument();
  });
});

describe("BlePage HFP AG diagnostics, privacy levels and capture", () => {
  it("blocks HFP capture outside Destructive mode and shows source verification", () => {
    const ctrl = controller({ hfpDiagnostics: hfpDiagnostics() });
    renderPage(ctrl, "safe", "a");
    const start = screen.getByRole("button", { name: /Start HFP AG capture/i });
    expect(start).toBeDisabled();
    expect(screen.getByText(/HFP AG capture requires Destructive Safety Mode/i)).toBeInTheDocument();
    expect(screen.getAllByText(/Privacy A:/i).length).toBeGreaterThan(0);
    expect(screen.getByText(/Account and session keys are generated in memory/i)).toBeInTheDocument();
    expect(screen.getAllByText(/Verified target source/i).length).toBeGreaterThan(0);
    expect(screen.getAllByText(/bluez_input.AA_BB_CC_\*\*_\*\*_\*\*.0/i).length).toBeGreaterThan(0);
  });

  it("requires the lab target at privacy A/B and allows normal capture at privacy C", async () => {
    const ctrl = controller({ hfpDiagnostics: hfpDiagnostics() });
    const { unmount } = renderPage(ctrl, "destructive", "a");
    const start = screen.getByRole("button", { name: /Start HFP AG capture/i });
    expect(start).toBeDisabled();
    expect(screen.getByText(/Privacy level A allows HFP capture only for the active BLE lab target/i)).toBeInTheDocument();
    unmount();

    const focused = controller({
      hfpDiagnostics: hfpDiagnostics(),
      status: status({ lab: { address: "AA:BB:CC:DD:EE:FF", addressType: "random", startedAt: 1, expiresAt: 600001 } }),
    });
    const focusedRender = renderPage(focused, "destructive", "b");
    fireEvent.change(focusedRender.getByLabelText("Capture cap (seconds)"), { target: { value: "30" } });
    fireEvent.click(focusedRender.getByRole("checkbox", { name: /Keep recording when stopped/i }));
    const enabled = focusedRender.getByRole("button", { name: /Start HFP AG capture/i });
    expect(enabled).toBeEnabled();
    fireEvent.click(enabled);
    await waitFor(() =>
      expect(focused.startHfp).toHaveBeenCalledWith("scratch", {
        address: "AA:BB:CC:DD:EE:FF",
        addressType: "random",
        durationS: 30,
        keep: true,
      }),
    );
    focusedRender.unmount();

    const normal = controller({ hfpDiagnostics: hfpDiagnostics() });
    renderPage(normal, "destructive", "c");
    const normalStart = screen.getByRole("button", { name: /Start HFP AG capture/i });
    expect(normalStart).toBeEnabled();
  });

  it("fails closed when the source is not verified and shows the diagnostics error", () => {
    const ctrl = controller({
      hfpDiagnostics: hfpDiagnostics({
        verified: false,
        captureSupported: false,
        verificationError: "no verified bluez5 HFP source for AA:BB:CC:**:**:**; refusing to record the host microphone or another source",
      }),
    });
    renderPage(ctrl, "destructive", "c");
    expect(screen.getByRole("button", { name: /Start HFP AG capture/i })).toBeDisabled();
    expect(screen.getAllByText(/refusing to record the host microphone/i).length).toBeGreaterThan(0);
    expect(screen.getByText(/HFP capture fails closed without a verified bluez5 Audio\/Source/i)).toBeInTheDocument();
  });

  it("shows a persistent recording banner with a timer and stops with the keep decision", async () => {
    const active = {
      id: "hfp-active",
      projectId: "scratch",
      addressMasked: "AA:BB:CC:**:**:**",
      addressType: "random",
      sourceNodeMasked: "bluez_input.AA_BB_CC_**_**_**.0",
      card: "bluez_card.AA_BB_CC_**_**_**",
      profile: "headset-audio-gateway",
      codec: "msbc",
      sampleRateHz: 16000,
      privacyLevel: "b",
      keepOnStop: false,
      durationS: 30,
      startedAt: 1000,
      expiresAt: 31000,
    };
    const state: HfpStateView = { active, last: null, error: null };
    const ctrl = controller({ hfpDiagnostics: hfpDiagnostics(), hfpState: state });
    renderPage(ctrl, "destructive", "b");
    expect(screen.getByText(/Recording active/i)).toBeInTheDocument();
    expect(screen.getByRole("timer", { name: /HFP recording timer/i })).toHaveTextContent(/≤ 30 s window/i);
    expect(screen.getAllByText(/AA:BB:CC:\*\*:\*\*:\*\*/i).length).toBeGreaterThan(0);
    const discard = screen.getByRole("button", { name: /Stop and discard/i });
    fireEvent.click(discard);
    await waitFor(() => expect(ctrl.stopHfp).toHaveBeenCalledWith(false));
    fireEvent.click(screen.getByRole("checkbox", { name: /Keep recording when stopped/i }));
    const keep = screen.getByRole("button", { name: /Stop and keep/i });
    fireEvent.click(keep);
    await waitFor(() => expect(ctrl.stopHfp).toHaveBeenCalledWith(true));
  });

  it("lists recordings masked, deletes kept files and gates explicit HTTPS upload at privacy C", async () => {
    const deleted = hfpRecording({ id: "hfp-2", kept: false, deleted: true, fileName: null, encrypted: false });
    const ctrl = controller({
      hfpRecordings: [hfpRecording(), deleted],
      hfpDiagnostics: hfpDiagnostics(),
    });
    const { unmount } = renderPage(ctrl, "destructive", "a");
    expect(screen.getAllByText(/AA:BB:CC:\*\*:\*\*:\*\*/i).length).toBeGreaterThan(0);
    expect(screen.queryByText("AA:BB:CC:DD:EE:FF")).not.toBeInTheDocument();
    expect(screen.getByText("Kept · encrypted .cruhfp")).toBeInTheDocument();
    expect(screen.getByText("Deleted")).toBeInTheDocument();
    expect(screen.queryByRole("button", { name: /^Upload$/i })).not.toBeInTheDocument();
    expect(screen.getByText(/Upload is disabled at privacy levels A and B/i)).toBeInTheDocument();
    fireEvent.click(screen.getByRole("button", { name: /Delete/i }));
    await waitFor(() => expect(ctrl.deleteHfp).toHaveBeenCalledWith("scratch", "hfp-1"));
    unmount();

    const uploadCtrl = controller({
      hfpRecordings: [hfpRecording()],
      hfpDiagnostics: hfpDiagnostics(),
    });
    renderPage(uploadCtrl, "destructive", "c");
    fireEvent.click(screen.getByRole("button", { name: /^Upload$/i }));
    fireEvent.change(screen.getByLabelText(/HTTPS endpoint/i), {
      target: { value: "https://upload.example.test/hfp.wav" },
    });
    fireEvent.click(screen.getByRole("button", { name: /Upload recording/i }));
    expect(screen.getByRole("alert")).toHaveTextContent(/explicit per-run confirmation/i);
    expect(uploadCtrl.uploadHfp).not.toHaveBeenCalled();
    fireEvent.click(screen.getByRole("checkbox", { name: /I confirm this one HTTPS upload/i }));
    fireEvent.click(screen.getByRole("button", { name: /Upload recording/i }));
    await waitFor(() =>
      expect(uploadCtrl.uploadHfp).toHaveBeenCalledWith(
        "scratch",
        "hfp-1",
        "https://upload.example.test/hfp.wav",
        true,
      ),
    );
  });
});
