import { useState } from "react";
import { Badge } from "../components/Badge";
import { EmptyState } from "../components/EmptyState";
import { ErrorBanner } from "../components/ErrorBanner";
import { Icon } from "../components/Icon";
import { PageHeader } from "../components/PageHeader";
import { Section } from "../components/Section";
import { SAFETY_LABELS } from "../components/safety";
import {
  ACCOUNT_KEY_NEVER_PERSISTED_NOTE,
  BLE_SAFETY_NOTE,
  SIM_MODES,
  blePrivacySummary,
  canRunKind,
  fastPairSummary,
  filterBleDevices,
  formatRssi,
  kindLabel,
  maskMac,
  pairingModeLabel,
  pairingModeTone,
  parseModelIdInput,
  requiredModeLabel,
  sortDevicesByRssi,
  statusSummary,
  validateFilterInput,
  verdictLabel,
  verdictTone,
} from "../features/ble/model";
import type { BleController } from "../features/ble/useBle";
import type { SafetyMode } from "../features/safety/model";
import type { BlePrivacyLevel } from "../platform/api";
import type { BleRunView, GattExploreView } from "../platform/ble-api";
import { formatTimestamp } from "../features/cve/model";
import "./ble.css";

type BlePageProps = {
  controller: BleController;
  safetyMode: SafetyMode;
  blePrivacy: BlePrivacyLevel;
  projectId: string;
  projectName: string;
  onBack: () => void;
};

function GattTree({ view }: { view: GattExploreView }) {
  return (
    <div className="ble-gatt">
      <p className="muted-note">
        Read-only exploration over {view.transport} for {maskMac(view.address)}. {view.services.length} service(s).
      </p>
      {view.services.length === 0 ? (
        <p className="muted-note">No GATT services were resolved.</p>
      ) : (
        view.services.map((service) => (
          <article key={service.uuid} className="ble-gatt-service">
            <header>
              <code>{service.uuid}</code>
              <Badge tone={service.primary ? "info" : "neutral"}>{service.primary ? "Primary" : "Secondary"}</Badge>
            </header>
            {service.characteristics.length === 0 ? (
              <p className="muted-note">No characteristics.</p>
            ) : (
              <ul className="ble-gatt-list">
                {service.characteristics.map((characteristic) => (
                  <li key={characteristic.uuid}>
                    <div>
                      <code>{characteristic.uuid}</code>
                      <span className="ble-gatt-props">{characteristic.properties.join(" · ") || "no properties"}</span>
                    </div>
                    {characteristic.valueHex != null ? (
                      <code className="ble-hex">{characteristic.valueHex || "(empty)"}</code>
                    ) : null}
                    {characteristic.valueAscii != null ? (
                      <span className="ble-ascii">“{characteristic.valueAscii}”</span>
                    ) : null}
                    {characteristic.readError ? (
                      <span className="ble-read-error">Read failed: {characteristic.readError}</span>
                    ) : null}
                  </li>
                ))}
              </ul>
            )}
          </article>
        ))
      )}
    </div>
  );
}

function RunDetail({ run }: { run: BleRunView }) {
  const evidence = run.evidence;
  return (
    <article className="ble-run-detail" aria-label="Selected BLE run evidence">
      <header>
        <div>
          <h3>{kindLabel(run.kind)}</h3>
          <p className="muted-note">
            {maskMac(run.address)} · {run.addressType} · {formatTimestamp(run.startedAt)} · {run.adapter ?? "no adapter"}
          </p>
        </div>
        <Badge tone={verdictTone(run.verdict)}>{verdictLabel(run.verdict)}</Badge>
      </header>
      <p className="ble-run-reason">{run.reason}</p>
      <dl className="kv-list ble-evidence-grid">
        <div>
          <dt>Mode</dt>
          <dd>{run.mode}</dd>
        </div>
        <div>
          <dt>Model</dt>
          <dd className="mono">{evidence.modelId != null ? `0x${evidence.modelId.toString(16).toUpperCase().padStart(6, "0")}` : "—"} {evidence.modelName ?? ""}</dd>
        </div>
        <div>
          <dt>Key source</dt>
          <dd>{evidence.modelKeySource ?? "—"}</dd>
        </div>
        <div>
          <dt>Firmware</dt>
          <dd className="mono">{evidence.firmware ?? "—"}</dd>
        </div>
        <div>
          <dt>Response</dt>
          <dd>{evidence.responseKind ?? "—"}</dd>
        </div>
        <div>
          <dt>Provider BR/EDR</dt>
          <dd className="mono">{evidence.providerBrEdrMasked ?? "—"}</dd>
        </div>
        <div>
          <dt>ATT error</dt>
          <dd className="mono">{evidence.attError != null ? `0x${evidence.attError.toString(16).padStart(2, "0")}` : "—"}</dd>
        </div>
        <div>
          <dt>Elapsed</dt>
          <dd className="mono">{evidence.elapsedMs} ms</dd>
        </div>
        <div>
          <dt>Passkey confirmed</dt>
          <dd>{evidence.passkeyConfirmed == null ? "—" : evidence.passkeyConfirmed ? "yes" : "no"}</dd>
        </div>
        <div>
          <dt>Bonded</dt>
          <dd>{evidence.bonded == null ? "—" : evidence.bonded ? "yes" : "no"}</dd>
        </div>
        <div>
          <dt>Account key write</dt>
          <dd>{evidence.accountKeyWrite ?? "not attempted"}</dd>
        </div>
        <div>
          <dt>Key persisted</dt>
          <dd>{`${evidence.accountKeyPersisted ? "yes" : "never"} · ${evidence.noKeyMaterialRecorded ? "no key material in records" : "check evidence"}`}</dd>
        </div>
      </dl>
      {evidence.pairingModeWarning ? (
        <div className="inline-warning" role="status">
          <Icon name="triangle-alert" size={15} />
          <span>The device advertised pairing mode, so a valid KBP response is not a state-predicate finding.</span>
        </div>
      ) : null}
      <ol className="ble-stages">
        {evidence.stages.map((stage, index) => (
          <li key={`${stage.stage}-${index}`}>
            <strong>{stage.stage}</strong>
            <span>{stage.detail}</span>
          </li>
        ))}
      </ol>
      {evidence.kbpRequestHex || evidence.kbpResponseHex ? (
        <details className="ble-evidence-raw">
          <summary>Encrypted KBP exchange bytes</summary>
          {evidence.kbpRequestHex ? (
            <div>
              <span>Request ({evidence.kbpRequestBytes ?? 0} bytes)</span>
              <code className="ble-hex">{evidence.kbpRequestHex}</code>
            </div>
          ) : null}
          {evidence.kbpResponseHex ? (
            <div>
              <span>Response (encrypted)</span>
              <code className="ble-hex">{evidence.kbpResponseHex}</code>
            </div>
          ) : null}
        </details>
      ) : null}
    </article>
  );
}

export function BlePage({
  controller,
  safetyMode,
  blePrivacy,
  projectId,
  projectName,
  onBack,
}: BlePageProps) {
  const [scanMode, setScanMode] = useState<"fastpair" | "all">("fastpair");
  const [allBleAck, setAllBleAck] = useState(false);
  const [query, setQuery] = useState("");
  const [modelQuery, setModelQuery] = useState("");
  const [modelInput, setModelInput] = useState("");
  const [keyInput, setKeyInput] = useState("");
  const [saltInput, setSaltInput] = useState("");
  const [filterInput, setFilterInput] = useState("");
  const [simMode, setSimMode] = useState("vulnerable");
  const [localError, setLocalError] = useState("");
  const [hfpDuration, setHfpDuration] = useState(10);
  const [hfpKeep, setHfpKeep] = useState(false);
  const [hfpUploadId, setHfpUploadId] = useState<string | null>(null);
  const [hfpUploadUrl, setHfpUploadUrl] = useState("");
  const [hfpUploadConfirmed, setHfpUploadConfirmed] = useState(false);

  const status = controller.status;
  const simulator = status?.simulator ?? null;
  const lab = status?.lab ?? null;
  const visibleDevices = sortDevicesByRssi(filterBleDevices(controller.devices, query));
  const selectedDevice = controller.detail?.device ?? null;
  const keyAvailable = Boolean(selectedDevice?.modelId != null && selectedDevice.modelHasPublicKey);
  const selectedHasFocus =
    selectedDevice != null && lab != null && lab.address.toUpperCase() === selectedDevice.address.toUpperCase();
  const simHasFocus =
    simulator != null && lab != null && lab.address.toUpperCase() === simulator.address.toUpperCase();
  const probeAllowed = canRunKind("probe", safetyMode);
  const labAllowed = canRunKind("lab_chain", safetyMode);
  const hfpDiagnostics = controller.hfpDiagnostics;
  const hfpActive = controller.hfpState?.active ?? null;
  const hfpFocusMatches =
    selectedDevice != null && lab != null && lab.address.toUpperCase() === selectedDevice.address.toUpperCase();
  const hfpPrivacyAllows = blePrivacy === "c" || hfpFocusMatches;
  const hfpSourceVerified = Boolean(hfpDiagnostics?.captureSupported && hfpDiagnostics.verified);
  const hfpStartAllowed =
    safetyMode === "destructive" &&
    selectedDevice != null &&
    hfpSourceVerified &&
    hfpPrivacyAllows &&
    !hfpActive;

  async function submitHfpUpload() {
    setLocalError("");
    if (!hfpUploadId) return;
    if (blePrivacy !== "c" || safetyMode !== "destructive") {
      setLocalError("HFP upload requires privacy level C and Destructive Safety Mode.");
      return;
    }
    if (!hfpUploadConfirmed) {
      setLocalError("HFP upload requires the explicit per-run confirmation checkbox.");
      return;
    }
    const endpoint = hfpUploadUrl.trim();
    if (!endpoint.startsWith("https://")) {
      setLocalError("HFP upload endpoint must use https:// (TLS).");
      return;
    }
    await controller.uploadHfp(projectId, hfpUploadId, endpoint, hfpUploadConfirmed);
  }

  async function startScan() {
    setLocalError("");
    if (scanMode === "all" && !allBleAck) {
      setLocalError("All-BLE scan requires the privacy acknowledgement checkbox; Fast Pair scan is the default.");
      return;
    }
    await controller.startScan(scanMode);
  }

  async function submitLookup() {
    setLocalError("");
    const parsed = parseModelIdInput(modelInput);
    if (parsed == null) {
      setLocalError("Model ID must be decimal or 0x-prefixed 24-bit hex.");
      return;
    }
    await controller.lookupModel(parsed);
  }

  async function submitFilter() {
    setLocalError("");
    const problem = validateFilterInput(keyInput, saltInput, filterInput);
    if (problem) {
      setLocalError(problem);
      return;
    }
    await controller.checkFilter(keyInput, saltInput, filterInput);
  }

  return (
    <div className="page ble-page tools-page">
      <PageHeader
        eyebrow="Wireless assessment"
        title="BLE / WhisperPair"
        description={`Scan LE advertisements, explore GATT, resolve Fast Pair models and verify the CVE-2025-36911 pairing-state predicate for the ${projectName} project. Account keys are never persisted, logged or exported.`}
        actions={
          <button type="button" className="btn" onClick={onBack}>
            <Icon name="arrow-right" size={14} className="ble-back-icon" />
            Back
          </button>
        }
      />

      {controller.error ? (
        <ErrorBanner title="BLE error" message={controller.error} onDismiss={controller.clearMessages} />
      ) : null}
      {localError ? (
        <ErrorBanner title="Check the form" message={localError} onDismiss={() => setLocalError("")} />
      ) : null}
      {controller.notice ? (
        <div className="notice" role="status">
          <Icon name="info" size={14} />
          <span>{controller.notice}</span>
        </div>
      ) : null}

      <div className="inline-warning" role="note">
        <Icon name="shield" size={16} />
        <span>
          {BLE_SAFETY_NOTE} Current Safety Mode: <strong>{SAFETY_LABELS[safetyMode]}</strong>.
        </span>
      </div>

      <Section
        title="Adapter and scan"
        description="Only BlueZ LE discovery on an explicit scan action; there is no background scanning. Fast Pair filters advertisements to service 0xFE2C."
        actions={
          <Badge tone={status?.scanning ? "info" : status?.available ? "safe" : "warn"}>
            {status?.scanning ? "Scanning" : status?.available ? "BlueZ ready" : "BlueZ unavailable"}
          </Badge>
        }
      >
        <div className="ble-status-row">
          <div>
            <strong>{statusSummary(status)}</strong>
            <p className="muted-note">
              {status?.adapters.map((adapter) => `${adapter.name}${adapter.address ? ` (${adapter.address})` : ""}`).join(" · ") || "No adapters detected."}
            </p>
            {status?.bluezError ? <p className="ble-read-error">{status.bluezError}</p> : null}
            {status?.scanError ? <p className="ble-read-error">Scan error: {status.scanError}</p> : null}
          </div>
          <div className="ble-toolbar">
            <button type="button" className="btn" onClick={() => void controller.refresh(projectId)} disabled={controller.loading || controller.busy}>
              <Icon name="refresh" size={14} />
              Refresh
            </button>
            {status?.scanning ? (
              <button type="button" className="btn btn-primary" onClick={() => void controller.stopScan()} disabled={controller.busy}>
                Stop scan
              </button>
            ) : (
              <button type="button" className="btn btn-primary" onClick={() => void startScan()} disabled={controller.busy || !status?.available}>
                Start scan
              </button>
            )}
            <button
              type="button"
              className="btn"
              onClick={() => void controller.purgeHistory()}
              disabled={controller.busy || controller.devices.length === 0}
            >
              Purge BLE history
            </button>
          </div>
        </div>
        <div className="ble-scan-options">
          <label className="tool-check">
            <input type="radio" name="ble-scan-mode" checked={scanMode === "fastpair"} onChange={() => setScanMode("fastpair")} />
            Fast Pair only (default, service 0xFE2C)
          </label>
          <label className="tool-check">
            <input type="radio" name="ble-scan-mode" checked={scanMode === "all"} onChange={() => setScanMode("all")} />
            All BLE advertisements
          </label>
          {scanMode === "all" ? (
            <label className="tool-check">
              <input type="checkbox" checked={allBleAck} onChange={(event) => setAllBleAck(event.target.checked)} />
              I understand all nearby BLE addresses and payloads will be stored locally for 24 hours; exports mask addresses by default.
            </label>
          ) : null}
        </div>
        {status?.scanning ? (
          <p className="muted-note">
            Scan active in {status.scanMode} mode. Press Refresh to import new devices; Stop scan closes BlueZ discovery.
          </p>
        ) : (
          <p className="muted-note">
            {status?.scanned ? `${status.scanned} new advertisement row(s) were stored by the last scan. ` : ""}
            Stored: {status?.deviceCount ?? 0} device(s).
          </p>
        )}
      </Section>

      <Section
        title="Nearby devices"
        description="Addresses are masked in the UI. Advertisement history is deduplicated by payload hash and 4 dBm RSSI buckets."
        actions={<Badge tone="neutral">{visibleDevices.length} shown</Badge>}
      >
        <div className="ble-filter-row">
          <div className="field">
            <label htmlFor="ble-device-search">Filter devices</label>
            <input
              id="ble-device-search"
              className="input"
              value={query}
              onChange={(event) => setQuery(event.target.value)}
              placeholder="Name, masked address, model ID"
            />
          </div>
        </div>
        {controller.devices.length === 0 ? (
          <EmptyState
            icon="bluetooth"
            title="No BLE devices stored"
            description="Start a Fast Pair or all-BLE scan with a powered BlueZ adapter, or use the loopback simulator below for deterministic verification."
          />
        ) : (
          <div className="table-wrap">
            <table className="data-table">
              <thead>
                <tr>
                  <th scope="col">Name</th>
                  <th scope="col">Address</th>
                  <th scope="col">RSSI</th>
                  <th scope="col">Model</th>
                  <th scope="col">Advertisement</th>
                  <th scope="col">Key</th>
                  <th scope="col">Action</th>
                </tr>
              </thead>
              <tbody>
                {visibleDevices.map((device) => (
                  <tr key={device.address}>
                    <td>{device.name ?? "Unnamed"}</td>
                    <td className="mono">{maskMac(device.address)} <span className="muted-note">{device.addressType}</span></td>
                    <td className="mono">{formatRssi(device.rssi)}</td>
                    <td>
                      {device.modelIdHex ? (
                        <>
                          <span className="mono">{device.modelIdHex}</span>
                          <div className="muted-note">{device.modelName ?? "Unknown model"}</div>
                        </>
                      ) : (
                        <span className="muted-note">Not read</span>
                      )}
                    </td>
                    <td>
                      <Badge tone={pairingModeTone(device)}>{pairingModeLabel(device)}</Badge>
                    </td>
                    <td>
                      <Badge tone={device.modelHasPublicKey ? "safe" : "warn"}>
                        {device.modelHasPublicKey ? "Public key available" : "Key unavailable"}
                      </Badge>
                    </td>
                    <td>
                      <button
                        type="button"
                        className="btn btn-sm"
                        onClick={() => void controller.selectDevice(device.address)}
                        disabled={controller.busy}
                      >
                        Inspect
                      </button>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </Section>

      {selectedDevice && controller.detail ? (
        <Section
          title={`Device ${selectedDevice.name ?? maskMac(selectedDevice.address)}`}
          description="Read-only overview, advertisement history, GATT explorer and WhisperPair verification."
          actions={
            <button type="button" className="btn btn-sm" onClick={() => void controller.selectDevice(null)}>
              Close device
            </button>
          }
        >
          <dl className="kv-list ble-device-grid">
            <div>
              <dt>Address</dt>
              <dd className="mono">{maskMac(selectedDevice.address)} · {selectedDevice.addressType}</dd>
            </div>
            <div>
              <dt>Model</dt>
              <dd>{selectedDevice.modelIdHex ? `${selectedDevice.modelIdHex} · ${selectedDevice.modelName ?? "unknown"}` : "Not read"}</dd>
            </div>
            <div>
              <dt>Fast Pair payload</dt>
              <dd>{fastPairSummary(selectedDevice.fastPair)}</dd>
            </div>
            <div>
              <dt>RSSI / TX</dt>
              <dd className="mono">{formatRssi(selectedDevice.rssi)} / {selectedDevice.txPower ?? "—"} dBm</dd>
            </div>
            <div>
              <dt>First seen</dt>
              <dd>{formatTimestamp(selectedDevice.firstSeen)}</dd>
            </div>
            <div>
              <dt>Last seen</dt>
              <dd>{formatTimestamp(selectedDevice.lastSeen)}</dd>
            </div>
            <div>
              <dt>Services</dt>
              <dd className="mono">{selectedDevice.uuids.length > 0 ? selectedDevice.uuids.join(", ") : "—"}</dd>
            </div>
            <div>
              <dt>Raw advertisement</dt>
              <dd className="mono ble-hex">{selectedDevice.rawHex || "—"}</dd>
            </div>
          </dl>

          <div className="ble-action-row">
            <button
              type="button"
              className="btn"
              onClick={() => void controller.exploreGatt(selectedDevice.address, status?.adapters[0]?.name ?? null)}
              disabled={controller.gattLoading}
            >
              {controller.gattLoading ? "Exploring GATT…" : "Explore GATT"}
            </button>
            {safetyMode === "destructive" ? (
              <button
                type="button"
                className="btn"
                onClick={() => void controller.focusLab(selectedDevice.address, selectedDevice.addressType)}
                disabled={controller.busy || selectedHasFocus}
              >
                {selectedHasFocus ? "Selected as lab target" : "Use as lab target"}
              </button>
            ) : null}
          </div>

          <div className="ble-verify-grid">
            <article className="ble-verify-card">
              <header>
                <h3>Passive verification</h3>
                <Badge tone="info">Safe+</Badge>
              </header>
              <p>Reads GATT model ID and firmware revision; never writes, bonds or sends a KBP request.</p>
              <button
                type="button"
                className="btn"
                onClick={() =>
                  void controller.verify(projectId, {
                    address: selectedDevice.address,
                    addressType: selectedDevice.addressType,
                    kind: "passive",
                    modelId: selectedDevice.modelId,
                    advertisedPairingMode: selectedDevice.fastPair?.kind === "discoverable",
                    adapter: status?.adapters[0]?.name ?? null,
                  })
                }
                disabled={controller.busy}
              >
                Run passive verification
              </button>
            </article>
            <article className="ble-verify-card">
              <header>
                <h3>Active KBP probe</h3>
                <Badge tone={probeAllowed ? "warn" : "neutral"}>Requires {requiredModeLabel("probe")}+</Badge>
              </header>
              <p>
                One valid initial public-key KBP write, decrypt and validate the response, then disconnect. No bond,
                passkey or account key. Needs the model public key and fails closed when it is missing.
              </p>
              {!probeAllowed ? (
                <p className="muted-note">Blocked in {SAFETY_LABELS[safetyMode]} mode. Raise Safety Mode to Intrusive or Destructive.</p>
              ) : null}
              {probeAllowed && selectedDevice.modelId == null ? (
                <p className="ble-read-error">No model ID is known for this device; probe fails closed.</p>
              ) : null}
              {probeAllowed && selectedDevice.modelId != null && !keyAvailable ? (
                <p className="ble-read-error">Model public key unavailable for {selectedDevice.modelIdHex}; probe fails closed.</p>
              ) : null}
              <button
                type="button"
                className="btn"
                onClick={() =>
                  void controller.verify(projectId, {
                    address: selectedDevice.address,
                    addressType: selectedDevice.addressType,
                    kind: "probe",
                    modelId: selectedDevice.modelId,
                    advertisedPairingMode: selectedDevice.fastPair?.kind === "discoverable",
                    adapter: status?.adapters[0]?.name ?? null,
                  })
                }
                disabled={controller.busy || !probeAllowed || !keyAvailable}
              >
                Run active KBP probe
              </button>
            </article>
            <article className="ble-verify-card">
              <header>
                <h3>WhisperPair lab chain</h3>
                <Badge tone={labAllowed ? "lab" : "neutral"}>Requires {requiredModeLabel("lab_chain")}</Badge>
              </header>
              <p>
                Keeps the link open to bond, exchange and compare the six-digit passkey, then writes one fresh
                account key. The key is discarded in memory and never stored, logged or exported.
              </p>
              {safetyMode !== "destructive" ? (
                <p className="muted-note">Blocked in {SAFETY_LABELS[safetyMode]} mode. The lab chain requires Destructive Safety Mode.</p>
              ) : !selectedHasFocus ? (
                <p className="muted-note">Bind this device as the single BLE lab target first.</p>
              ) : (
                <p className="muted-note">Lab target bound. One link, one device, one account-key write.</p>
              )}
              {safetyMode === "destructive" ? (
                <button
                  type="button"
                  className="btn"
                  onClick={() =>
                    void controller.verify(projectId, {
                      address: selectedDevice.address,
                      addressType: selectedDevice.addressType,
                      kind: "lab_chain",
                      modelId: selectedDevice.modelId,
                      advertisedPairingMode: selectedDevice.fastPair?.kind === "discoverable",
                      adapter: status?.adapters[0]?.name ?? null,
                    })
                  }
                  disabled={controller.busy || !selectedHasFocus || !keyAvailable}
                >
                  Run lab chain
                </button>
              ) : null}
            </article>
          </div>

          {controller.gatt ? (
            <div className="ble-subsection">
              <h3>GATT explorer</h3>
              <GattTree view={controller.gatt} />
            </div>
          ) : null}

          <div className="ble-subsection">
            <h3>Advertisement history</h3>
            {controller.detail.advertisements.length === 0 ? (
              <p className="muted-note">No stored advertisements for this device yet.</p>
            ) : (
              <div className="table-wrap">
                <table className="data-table">
                  <thead>
                    <tr>
                      <th scope="col">Seen</th>
                      <th scope="col">RSSI</th>
                      <th scope="col">Fast Pair</th>
                      <th scope="col">Payload hash</th>
                      <th scope="col">Raw hex</th>
                    </tr>
                  </thead>
                  <tbody>
                    {controller.detail.advertisements.map((advertisement) => (
                      <tr key={advertisement.id}>
                        <td>{formatTimestamp(advertisement.ts)}</td>
                        <td className="mono">{formatRssi(advertisement.rssi)}</td>
                        <td>{fastPairSummary(advertisement.fastPair)}</td>
                        <td className="mono">{advertisement.payloadHash.slice(0, 12)}…</td>
                        <td className="mono ble-hex">{advertisement.rawHex || "—"}</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            )}
          </div>
        </Section>
      ) : null}

      <Section
        title="Fast Pair simulator"
        description="A loopback-only TCP Fast Pair Provider used to prove verdicts, fail-closed behaviour and the lab chain without touching consumer devices. It is not a radio and never impersonates an accessory over Bluetooth."
        actions={
          <Badge tone={simulator ? "lab" : "neutral"}>{simulator ? `Running · ${simulator.mode}` : "Stopped"}</Badge>
        }
      >
        {simulator ? (
          <div className="ble-sim">
            <dl className="kv-list ble-device-grid">
              <div>
                <dt>Mode</dt>
                <dd>{SIM_MODES.find((item) => item.id === simulator.mode)?.label ?? simulator.mode}</dd>
              </div>
              <div>
                <dt>Device address</dt>
                <dd className="mono">{maskMac(simulator.address)}</dd>
              </div>
              <div>
                <dt>Simulator model</dt>
                <dd className="mono">{simulator.modelIdHex} · test key</dd>
              </div>
              <div>
                <dt>Loopback socket</dt>
                <dd className="mono">{simulator.socket}</dd>
              </div>
            </dl>
            <div className="ble-action-row">
              <button
                type="button"
                className="btn"
                onClick={() => void controller.exploreSimGatt(simulator.sessionId)}
                disabled={controller.gattLoading}
              >
                {controller.gattLoading ? "Exploring GATT…" : "Explore simulator GATT"}
              </button>
              <button
                type="button"
                className="btn"
                onClick={() => void controller.simVerify(projectId, simulator.sessionId, "passive")}
                disabled={controller.busy}
              >
                Simulator passive
              </button>
              <button
                type="button"
                className="btn"
                onClick={() => void controller.simVerify(projectId, simulator.sessionId, "probe")}
                disabled={controller.busy || !probeAllowed}
                title={!probeAllowed ? `Requires ${requiredModeLabel("probe")} Safety Mode` : undefined}
              >
                Simulator KBP probe
              </button>
              <button
                type="button"
                className="btn"
                onClick={() => void controller.simVerify(projectId, simulator.sessionId, "lab_chain")}
                disabled={controller.busy || !labAllowed || !simHasFocus}
                title={
                  !labAllowed
                    ? `Requires ${requiredModeLabel("lab_chain")} Safety Mode`
                    : !simHasFocus
                      ? "Bind the simulator as the lab target first"
                      : undefined
                }
              >
                Simulator lab chain
              </button>
              {safetyMode === "destructive" ? (
                <button
                  type="button"
                  className="btn"
                  onClick={() => void controller.focusLab(simulator.address, simulator.addressType)}
                  disabled={controller.busy || simHasFocus}
                >
                  {simHasFocus ? "Simulator is lab target" : "Use simulator as lab target"}
                </button>
              ) : null}
              <button type="button" className="btn" onClick={() => void controller.stopSim()} disabled={controller.busy}>
                Stop simulator
              </button>
            </div>
            {!probeAllowed ? (
              <p className="muted-note">Simulator KBP probe is blocked in {SAFETY_LABELS[safetyMode]} mode.</p>
            ) : null}
            {safetyMode !== "destructive" ? (
              <p className="muted-note">Simulator lab chain needs Destructive Safety Mode.</p>
            ) : null}
            {controller.gatt ? (
              <div className="ble-subsection">
                <h3>Simulator GATT tree</h3>
                <GattTree view={controller.gatt} />
              </div>
            ) : null}
          </div>
        ) : (
          <div className="ble-sim-start">
            <div className="field">
              <label htmlFor="ble-sim-mode">Simulator mode</label>
              <select id="ble-sim-mode" className="input" value={simMode} onChange={(event) => setSimMode(event.target.value)}>
                {SIM_MODES.map((mode) => (
                  <option key={mode.id} value={mode.id}>
                    {mode.label}
                  </option>
                ))}
              </select>
              <span className="muted-note">{SIM_MODES.find((mode) => mode.id === simMode)?.description}</span>
            </div>
            <button type="button" className="btn btn-primary" onClick={() => void controller.startSim(simMode)} disabled={controller.busy}>
              Start simulator
            </button>
          </div>
        )}
      </Section>

      {lab ? (
        <Section
          title="BLE lab target"
          description="One named device at a time; the focus expires after ten minutes and is cleared when Safety Mode drops."
          actions={<Badge tone="lab">{lab.addressType}</Badge>}
        >
          <div className="ble-lab-row">
            <div>
              <strong className="mono">{maskMac(lab.address)}</strong>
              <p className="muted-note">
                Bound at {formatTimestamp(lab.startedAt)} · expires at {formatTimestamp(lab.expiresAt)}
              </p>
            </div>
            <button type="button" className="btn" onClick={() => void controller.releaseLab()} disabled={controller.busy}>
              Release lab target
            </button>
          </div>
        </Section>
      ) : null}

      <Section
        title="HFP Audio Gateway diagnostics and capture"
        description="PipeWire/WirePlumber HFP AG diagnostics and local recording. Capture is an explicit action; the source must be a verified bluez5 Audio/Source belonging to the selected device, never the host microphone."
        actions={
          <Badge tone={blePrivacy === "a" ? "neutral" : blePrivacy === "b" ? "info" : "warn"}>
            BLE privacy {blePrivacy.toUpperCase()}
          </Badge>
        }
      >
        <div className="inline-warning" role="note">
          <Icon name="shield" size={16} />
          <span>
            <strong>Privacy {blePrivacy.toUpperCase()}:</strong> {blePrivacySummary(blePrivacy)}{" "}
            {ACCOUNT_KEY_NEVER_PERSISTED_NOTE}
          </span>
        </div>
        <div className="ble-action-row">
          <button
            type="button"
            className="btn"
            onClick={() => void controller.loadHfpDiagnostics(selectedDevice?.address ?? null)}
            disabled={controller.hfpBusy}
          >
            Refresh HFP diagnostics
          </button>
          {hfpDiagnostics ? (
            <>
              <Badge tone={hfpDiagnostics.pactlAvailable ? "safe" : "warn"}>
                pactl {hfpDiagnostics.pactlAvailable ? "available" : "missing"}
              </Badge>
              <Badge tone={hfpDiagnostics.pwRecordAvailable ? "safe" : "warn"}>
                pw-record {hfpDiagnostics.pwRecordAvailable ? "available" : "missing"}
              </Badge>
              <Badge tone={hfpDiagnostics.verified ? "safe" : "warn"}>
                {hfpDiagnostics.verified ? "Verified target source" : "Source not verified"}
              </Badge>
            </>
          ) : null}
        </div>
        {hfpDiagnostics ? (
          <div className="hfp-diagnostics">
            <p className="muted-note">
              {hfpDiagnostics.pipewireServer ?? "PipeWire server information unavailable"} ·{" "}
              {hfpDiagnostics.cards.length} BlueZ audio card(s) · {hfpDiagnostics.sources.length} source node(s).
            </p>
            {hfpDiagnostics.diagnosticsError ? (
              <p className="ble-read-error">{hfpDiagnostics.diagnosticsError}</p>
            ) : null}
            {hfpDiagnostics.cards.length > 0 ? (
              <ul className="hfp-card-list">
                {hfpDiagnostics.cards.map((card) => (
                  <li key={card.name}>
                    <code>{card.name}</code> <span className="mono">{card.addressMasked}</span>
                    <span className="muted-note">
                      {" "}
                      ·{" "}
                      {card.profiles
                        .filter((profile) => profile.isAg)
                        .map(
                          (profile) =>
                            `${profile.name}${profile.available ? "" : " (unavailable)"}${profile.active ? " (active)" : ""}`,
                        )
                        .join(", ") || "no HFP AG profile"}
                    </span>
                  </li>
                ))}
              </ul>
            ) : (
              <p className="muted-note">
                No BlueZ audio card is present. Pair or connect an HFP AG target in PipeWire/BlueZ; no capture can start
                without a verified source.
              </p>
            )}
            {hfpDiagnostics.targetAddressMasked ? (
              <dl className="kv-list ble-device-grid">
                <div>
                  <dt>Target</dt>
                  <dd className="mono">{hfpDiagnostics.targetAddressMasked}</dd>
                </div>
                <div>
                  <dt>Card / AG profile</dt>
                  <dd className="mono">
                    {hfpDiagnostics.targetCard ?? "card not found"}
                    {hfpDiagnostics.targetAgProfile ? ` · ${hfpDiagnostics.targetAgProfile}` : ""}
                    {hfpDiagnostics.targetAgActive ? " (active)" : ""}
                  </dd>
                </div>
                <div>
                  <dt>Verified source</dt>
                  <dd className="mono">
                    {hfpDiagnostics.verified
                      ? `${hfpDiagnostics.targetSourceNodeMasked ?? "—"} · ${(hfpDiagnostics.targetCodec ?? "cvsd").toUpperCase()} · ${hfpDiagnostics.targetSampleRateHz ?? 16000} Hz`
                      : "none"}
                  </dd>
                </div>
              </dl>
            ) : null}
            {hfpDiagnostics.verificationError ? (
              <p className="ble-read-error">{hfpDiagnostics.verificationError}</p>
            ) : null}
          </div>
        ) : (
          <p className="muted-note">HFP diagnostics have not loaded yet.</p>
        )}

        <div className="hfp-controls">
          <div className="field">
            <label htmlFor="hfp-duration">Capture cap (seconds)</label>
            <select
              id="hfp-duration"
              className="input"
              value={hfpDuration}
              onChange={(event) => setHfpDuration(Number(event.target.value))}
              disabled={Boolean(hfpActive)}
            >
              {[5, 10, 30, 60].map((seconds) => (
                <option key={seconds} value={seconds}>
                  {seconds} s
                </option>
              ))}
            </select>
          </div>
          <label className="tool-check">
            <input
              type="checkbox"
              checked={hfpKeep}
              onChange={(event) => setHfpKeep(event.target.checked)}
            />
            Keep recording when stopped (otherwise only metadata and SHA-256 are kept and the file is deleted)
          </label>
          {hfpActive ? (
            <div className="hfp-banner" role="status">
              <div>
                <strong>Recording active</strong> · {hfpActive.addressMasked} · {hfpActive.sourceNodeMasked} ·{" "}
                {hfpActive.codec.toUpperCase()} {hfpActive.sampleRateHz} Hz · {hfpActive.profile}
              </div>
              <div className="hfp-timer" role="timer" aria-label="HFP recording timer">
                <span
                  className="hfp-timer-bar"
                  style={{ animationDuration: `${hfpActive.durationS}s` }}
                  aria-hidden="true"
                />
                <span>
                  ≤ {hfpActive.durationS} s window · started {formatTimestamp(hfpActive.startedAt)} · expires{" "}
                  {formatTimestamp(hfpActive.expiresAt)} · privacy {hfpActive.privacyLevel.toUpperCase()}
                </span>
              </div>
              <button
                type="button"
                className="btn btn-primary"
                onClick={() => void controller.stopHfp(hfpKeep)}
                disabled={controller.hfpBusy}
              >
                {hfpKeep ? "Stop and keep" : "Stop and discard"}
              </button>
            </div>
          ) : (
            <button
              type="button"
              className="btn btn-primary"
              onClick={() => {
                if (!selectedDevice) return;
                void controller.startHfp(projectId, {
                  address: selectedDevice.address,
                  addressType: selectedDevice.addressType,
                  durationS: hfpDuration,
                  keep: hfpKeep,
                });
              }}
              disabled={!hfpStartAllowed || controller.hfpBusy}
            >
              Start HFP AG capture
            </button>
          )}
        </div>
        {safetyMode !== "destructive" ? (
          <p className="muted-note">
            HFP AG capture requires Destructive Safety Mode (with the lab target at levels A/B, or explicit
            normal-device capture at level C).
          </p>
        ) : null}
        {safetyMode === "destructive" && !selectedDevice ? (
          <p className="muted-note">Select a nearby or stored device to verify its HFP source and capture.</p>
        ) : null}
        {safetyMode === "destructive" && selectedDevice && blePrivacy !== "c" && !hfpFocusMatches ? (
          <p className="muted-note">
            Privacy level {blePrivacy.toUpperCase()} allows HFP capture only for the active BLE lab target. Select this
            device as the lab target or use privacy level C.
          </p>
        ) : null}
        {safetyMode === "destructive" && selectedDevice && !hfpSourceVerified ? (
          <p className="muted-note">
            HFP capture fails closed without a verified bluez5 Audio/Source for {maskMac(selectedDevice.address)}; the
            host microphone is never recorded.
          </p>
        ) : null}
        {controller.hfpState?.error ? (
          <p className="ble-read-error">Last HFP capture error: {controller.hfpState.error}</p>
        ) : null}

        <div className="ble-subsection">
          <h3>HFP AG recordings</h3>
          <p className="muted-note">
            Local metadata and hashes stay in SQLite; kept files live under the private data directory for this
            project. Deleting removes the file and keeps the audit row.
          </p>
          {controller.hfpRecordings.length === 0 ? (
            <p className="muted-note">No HFP AG recordings yet.</p>
          ) : (
            <div className="table-wrap">
              <table className="data-table hfp-recordings-table">
                <thead>
                  <tr>
                    <th scope="col">When</th>
                    <th scope="col">Target / source</th>
                    <th scope="col">Codec</th>
                    <th scope="col">Duration</th>
                    <th scope="col">SHA-256</th>
                    <th scope="col">State / upload</th>
                    <th scope="col">Action</th>
                  </tr>
                </thead>
                <tbody>
                  {controller.hfpRecordings.map((recording) => (
                    <tr key={recording.id}>
                      <td>{formatTimestamp(recording.startedAt)}</td>
                      <td className="mono">
                        {maskMac(recording.address)}
                        <div className="muted-note">{recording.sourceNodeMasked}</div>
                      </td>
                      <td className="mono">
                        {recording.codec.toUpperCase()} · {recording.sampleRateHz} Hz
                      </td>
                      <td className="mono">{(recording.durationMs / 1000).toFixed(1)} s</td>
                      <td className="mono" title={recording.sha256}>
                        {recording.sha256.slice(0, 12)}…
                      </td>
                      <td>
                        <Badge tone={recording.kept ? "safe" : "neutral"}>
                          {recording.kept
                            ? recording.encrypted
                              ? "Kept · encrypted .cruhfp"
                              : "Kept · 0600 WAV"
                            : "Deleted"}
                        </Badge>
                        <div className="muted-note">
                          Privacy {recording.privacyLevel.toUpperCase()} · upload {recording.uploadStatus}
                          {recording.uploadHost ? ` (${recording.uploadHost})` : ""}
                        </div>
                      </td>
                      <td className="hfp-actions">
                        {recording.kept && !recording.deleted ? (
                          <>
                            <button
                              type="button"
                              className="btn btn-sm"
                              onClick={() => void controller.deleteHfp(projectId, recording.id)}
                              disabled={controller.hfpBusy}
                            >
                              Delete
                            </button>
                            {blePrivacy === "c" && safetyMode === "destructive" ? (
                              <button
                                type="button"
                                className="btn btn-sm"
                                onClick={() => {
                                  setHfpUploadId(recording.id);
                                  setHfpUploadUrl("");
                                  setHfpUploadConfirmed(false);
                                }}
                                disabled={controller.hfpBusy}
                              >
                                Upload
                              </button>
                            ) : null}
                          </>
                        ) : (
                          <span className="muted-note">No file retained</span>
                        )}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
          {blePrivacy !== "c" ? (
            <p className="muted-note">
              Upload is disabled at privacy levels A and B; recordings stay local and can be deleted.
            </p>
          ) : null}
          {hfpUploadId ? (
            <div className="hfp-upload-form">
              <h4>Explicit per-run upload · {hfpUploadId}</h4>
              <div className="field">
                <label htmlFor="hfp-upload-endpoint">HTTPS endpoint (user-provided)</label>
                <input
                  id="hfp-upload-endpoint"
                  className="input mono"
                  value={hfpUploadUrl}
                  onChange={(event) => setHfpUploadUrl(event.target.value)}
                  placeholder="https://upload.example.test/hfp.wav"
                  autoComplete="off"
                  spellCheck={false}
                />
              </div>
              <label className="tool-check">
                <input
                  type="checkbox"
                  checked={hfpUploadConfirmed}
                  onChange={(event) => setHfpUploadConfirmed(event.target.checked)}
                />
                I confirm this one HTTPS upload of the decrypted recording to the endpoint above; nothing else is
                uploaded.
              </label>
              <div className="ble-action-row">
                <button type="button" className="btn btn-primary" onClick={() => void submitHfpUpload()} disabled={controller.hfpBusy}>
                  Upload recording
                </button>
                <button type="button" className="btn" onClick={() => setHfpUploadId(null)} disabled={controller.hfpBusy}>
                  Cancel
                </button>
              </div>
            </div>
          ) : null}
        </div>
      </Section>

      <Section
        title="Fast Pair model database"
        description="Bundled KU Leuven WhisperPair metadata and public keys (CC BY 4.0) plus the model ID catalog. Verification fails closed when a model key is missing."
        actions={<Badge tone="info">{controller.catalog ? `${controller.catalog.keyedModels} keyed · ${controller.catalog.catalogModels} catalog` : "Loading"}</Badge>}
      >
        <p className="muted-note">
          {controller.catalog
            ? `Version ${controller.catalog.version} · license ${controller.catalog.license} · ${controller.catalog.attribution}`
            : "Model database metadata is being loaded."}
        </p>
        <div className="ble-model-grid">
          <div className="ble-model-lookup">
            <div className="field">
              <label htmlFor="ble-model-id">Model ID</label>
              <input
                id="ble-model-id"
                className="input"
                value={modelInput}
                onChange={(event) => setModelInput(event.target.value)}
                placeholder="0x1D41CD or 1917389"
              />
            </div>
            <button type="button" className="btn" onClick={() => void submitLookup()} disabled={controller.busy}>
              Look up model
            </button>
            <div className="field">
              <label htmlFor="ble-model-search">Search catalog</label>
              <div className="ble-inline-form">
                <input
                  id="ble-model-search"
                  className="input"
                  value={modelQuery}
                  onChange={(event) => setModelQuery(event.target.value)}
                  placeholder="Sony, JBL, 0xD446A7"
                />
                <button type="button" className="btn" onClick={() => void controller.searchModels(modelQuery)} disabled={controller.busy}>
                  Search
                </button>
              </div>
            </div>
          </div>
          <div className="ble-model-result">
            {controller.modelResult ? (
              <article className="ble-model-card">
                <header>
                  <h3>{controller.modelResult.name ?? "Unknown model"}</h3>
                  <Badge tone={controller.modelResult.known ? (controller.modelResult.hasPublicKey ? "safe" : "warn") : "neutral"}>
                    {controller.modelResult.modelIdHex}
                  </Badge>
                </header>
                <p className="muted-note">
                  {controller.modelResult.known
                    ? `${controller.modelResult.vendor ?? "Vendor unknown"} · ${controller.modelResult.deviceType ?? "type unknown"}`
                    : "Not present in the bundled model catalog."}
                </p>
                <p>
                  {controller.modelResult.hasPublicKey
                    ? "Anti-spoofing public key available; active probe can run."
                    : "Model public key unavailable; active probe fails closed."}
                </p>
                {controller.modelResult.features.length > 0 ? (
                  <p className="muted-note">Features: {controller.modelResult.features.join(", ")}</p>
                ) : null}
                <p className="muted-note">
                  {controller.modelResult.source ?? "No source"} {controller.modelResult.license ? `· ${controller.modelResult.license}` : ""}
                </p>
              </article>
            ) : (
              <p className="muted-note">Look up a model ID to see its name, vendor and public-key availability.</p>
            )}
            {controller.modelResults.length > 0 ? (
              <ul className="ble-model-list">
                {controller.modelResults.map((entry) => (
                  <li key={entry.modelId}>
                    <button type="button" className="btn btn-sm" onClick={() => void controller.lookupModel(entry.modelId)}>
                      {entry.modelIdHex}
                    </button>
                    <span>{entry.name ?? "Unknown"}</span>
                    <Badge tone={entry.hasPublicKey ? "safe" : "warn"}>{entry.hasPublicKey ? "key" : "no key"}</Badge>
                  </li>
                ))}
              </ul>
            ) : null}
          </div>
        </div>
      </Section>

      <Section
        title="Account-key filter check"
        description="Read-only Bloom filter membership check. The key stays in this request, is never stored or logged, and a match is probabilistic, not proof."
      >
        <div className="ble-filter-fields">
          <div className="field">
            <label htmlFor="ble-filter-key">Account key (16 bytes hex)</label>
            <input
              id="ble-filter-key"
              className="input mono"
              value={keyInput}
              onChange={(event) => setKeyInput(event.target.value)}
              placeholder="11223344556677889900aabbccddeeff"
              autoComplete="off"
              spellCheck={false}
            />
          </div>
          <div className="field">
            <label htmlFor="ble-filter-salt">Salt (2 bytes hex)</label>
            <input
              id="ble-filter-salt"
              className="input mono"
              value={saltInput}
              onChange={(event) => setSaltInput(event.target.value)}
              placeholder="c7c8"
              autoComplete="off"
              spellCheck={false}
            />
          </div>
          <div className="field">
            <label htmlFor="ble-filter-bytes">Filter bytes (hex)</label>
            <input
              id="ble-filter-bytes"
              className="input mono"
              value={filterInput}
              onChange={(event) => setFilterInput(event.target.value)}
              placeholder="020c802a"
              autoComplete="off"
              spellCheck={false}
            />
          </div>
          <button type="button" className="btn" onClick={() => void submitFilter()} disabled={controller.busy}>
            Check filter
          </button>
        </div>
        {controller.filterResult ? (
          <div className="ble-filter-result" role="status">
            <Badge tone={controller.filterResult.matched ? "info" : "neutral"}>
              {controller.filterResult.matched ? "May contain this key" : "Not in filter"}
            </Badge>
            <span>
              Filter size {controller.filterResult.filterBytes} B. {controller.filterResult.caveat}
            </span>
          </div>
        ) : null}
      </Section>

      <Section
        title="Verification history"
        description={`Runs stored for the ${projectName} project. Raw decrypted addresses stay local and are masked in the UI; no key material is stored.`}
        actions={
          status?.operationRunning ? (
            <button type="button" className="btn btn-sm" onClick={() => void controller.cancelOperation()}>
              Cancel running {status.operationKind ?? "operation"}
            </button>
          ) : (
            <Badge tone="neutral">{controller.runs.length} run(s)</Badge>
          )
        }
      >
        {controller.runs.length === 0 ? (
          <p className="muted-note">No verification or lab runs yet.</p>
        ) : (
          <div className="table-wrap">
            <table className="data-table ble-runs-table">
              <thead>
                <tr>
                  <th scope="col">When</th>
                  <th scope="col">Device</th>
                  <th scope="col">Check</th>
                  <th scope="col">Verdict</th>
                  <th scope="col">Reason</th>
                  <th scope="col">Action</th>
                </tr>
              </thead>
              <tbody>
                {controller.runs.map((run) => (
                  <tr key={run.id}>
                    <td>{formatTimestamp(run.startedAt)}</td>
                    <td className="mono">{maskMac(run.address)}</td>
                    <td>{kindLabel(run.kind)}</td>
                    <td>
                      <Badge tone={verdictTone(run.verdict)}>{verdictLabel(run.verdict)}</Badge>
                    </td>
                    <td className="ble-reason-cell">{run.reason}</td>
                    <td>
                      <button type="button" className="btn btn-sm" onClick={() => controller.selectRun(run)}>
                        View evidence
                      </button>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
        {controller.selectedRun ? <RunDetail run={controller.selectedRun} /> : null}
      </Section>
    </div>
  );
}
