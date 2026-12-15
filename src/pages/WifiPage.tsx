import { useState, type FormEvent } from "react";
import { Badge } from "../components/Badge";
import { EmptyState } from "../components/EmptyState";
import { ErrorBanner } from "../components/ErrorBanner";
import { Icon } from "../components/Icon";
import { PageHeader } from "../components/PageHeader";
import { Section } from "../components/Section";
import {
  HANDSHAKE_STATUS_TONES,
  CRACK_STATUS_TONES,
  adapterFingerprint,
  capabilityMatrix,
  capabilitySummary,
  formatBytesShort,
  maskMac,
  phaseLabel,
  phaseTone,
  selectedAdapterMatches,
  sharedMacAllowed,
  validateBssidInput,
  validateChannelInput,
  validateDeauthCount,
  validateDurationSeconds,
  isUnicastMac,
  normalizeMacInput,
} from "../features/wifi/model";
import type { WifiController } from "../features/wifi/useWifi";
import { formatTimestamp } from "../features/cve/model";
import type { SafetyMode } from "../features/safety/model";
import type { HandshakeRecord, WifiAdapter } from "../platform/api";
import "./wifi.css";

type WifiPageProps = {
  controller: WifiController;
  safetyMode: SafetyMode;
  projectId: string;
  projectName: string;
  onBack: () => void;
};

type WifiTab = "session" | "handshakes" | "wordlists";

const UNKNOWN = "—";

function formatDbm(value: number): string {
  return value === 0 ? UNKNOWN : `${value} dBm`;
}

function AdapterRow({
  adapter,
  controller,
  selected,
  sharedAck,
}: {
  adapter: WifiAdapter;
  controller: WifiController;
  selected: boolean;
  sharedAck: boolean;
}) {
  const busy = controller.loading;
  return (
    <tr className={selected ? "wifi-row-selected" : undefined}>
      <td className="mono">{adapter.name}</td>
      <td>
        <Badge tone={adapter.internal ? "warn" : adapter.bus === "usb" ? "info" : "neutral"}>
          {adapter.internal ? "Internal · protected" : adapter.bus === "usb" ? "External USB" : adapter.bus}
        </Badge>
      </td>
      <td className="mono">{adapter.phy}</td>
      <td className="mono">{adapter.driver}</td>
      <td className="mono cell-wrap">{maskMac(adapter.permanentMac)}</td>
      <td className="cell-wrap">
        <div className="wifi-badge-row">
          {adapter.monitorSupported ? <Badge tone="info">monitor</Badge> : null}
          {adapter.netnsSupported ? <Badge tone="info">set_wiphy_netns</Badge> : null}
          {adapter.rfkillHard ? <Badge tone="danger">rfkill hard</Badge> : null}
          {adapter.rfkillSoft ? <Badge tone="warn">rfkill soft</Badge> : null}
        </div>
        <span className="wifi-small-note">{adapter.reason ?? "eligible for isolated mode"}</span>
      </td>
      <td>
        <div className="wifi-actions">
          {selected ? <Badge tone="safe">Selected</Badge> : null}
          {adapter.eligibleIsolated ? (
            <button
              type="button"
              className="btn btn-sm"
              disabled={busy}
              onClick={() => {
                void controller.selectAdapter(adapter, false, false);
              }}
            >
              Use isolated
            </button>
          ) : null}
          {adapter.eligibleShared ? (
            <button
              type="button"
              className="btn btn-sm"
              disabled={busy || !sharedAck}
              title={sharedAck ? "Use the primary interface in shared mode" : "Confirm the shared adapter warning first"}
              onClick={() => {
                void controller.selectAdapter(adapter, true, sharedAck);
              }}
            >
              Use shared
            </button>
          ) : null}
        </div>
      </td>
    </tr>
  );
}

function SessionStatus({ controller }: { controller: WifiController }) {
  const session = controller.session;
  if (!session) return <p className="muted-note">Loading WiFi session state…</p>;
  if (!session.helperInstalled) {
    return (
      <div className="wifi-warning" role="status">
        <Icon name="triangle-alert" size={16} />
        <div>
          <strong>crucible-helper is not installed.</strong>
          <p>
            WiFi isolation requires the root-owned helper at <code>/usr/lib/crucible/crucible-helper</code>.
            Install it from the packaging step, then refresh.
          </p>
        </div>
      </div>
    );
  }
  const capabilities = capabilityMatrix(Boolean(session.adapter), session);
  return (
    <>
      <div className="wifi-status-strip">
        <span>
          <strong>Phase</strong> <Badge tone={phaseTone(session.phase)}>{phaseLabel(session.phase)}</Badge>
        </span>
        <span>
          <strong>Mode</strong>{" "}
          <Badge tone={session.shared ? "warn" : "info"}>
            {session.shared ? "Shared adapter · not isolated" : "Isolated namespace"}
          </Badge>
        </span>
        <span>
          <strong>Proven</strong>{" "}
          <span className="mono">{capabilitySummary(capabilities).join(" · ") || "none"}</span>
        </span>
        {session.channel ? (
          <span>
            <strong>Channel</strong> <span className="mono">{session.channel}</span>
          </span>
        ) : null}
        {session.adapter ? (
          <span className="mono wifi-fingerprint" title={adapterFingerprint({
            name: "",
            driver: "",
            bus: session.shared ? "pci" : "usb",
            mac: session.adapter.mac,
            permanentMac: session.adapter.mac,
            phy: session.adapter.phy,
            usbPath: session.adapter.usbPath,
            modes: [],
            internal: session.shared,
            monitorSupported: false,
            netnsSupported: false,
            rfkillIndex: null,
            rfkillSoft: false,
            rfkillHard: false,
            eligibleIsolated: false,
            eligibleShared: false,
            reason: null,
          })}>
            {maskMac(session.adapter.mac)} · {session.adapter.phy}
          </span>
        ) : null}
      </div>
      {session.shared ? (
        <div className="wifi-warning" role="status">
          <Icon name="triangle-alert" size={16} />
          <div>
            <strong>Shared adapter is not isolated.</strong>
            <p>
              Crucible may use your primary WiFi interface for monitor or capture. Normal connectivity may drop.
              Stopping the session removes the transient <code>crucible-mon</code> interface and restores the link.
            </p>
          </div>
        </div>
      ) : null}
      {session.stale || controller.inventory?.staleNetns ? (
        <div className="wifi-warning" role="status">
          <Icon name="triangle-alert" size={16} />
          <div>
            <strong>A stale attack namespace exists.</strong>
            <p>No active session owns it. Recover to return the wiphy and delete the namespace.</p>
            <button
              type="button"
              className="btn btn-sm"
              disabled={controller.recovering}
              onClick={() => {
                void controller.recover();
              }}
            >
              {controller.recovering ? "Recovering…" : "Recover stale session"}
            </button>
          </div>
        </div>
      ) : null}
      {session.internalDefaultIntact === false ? (
        <div className="wifi-warning" role="status">
          <Icon name="octagon-alert" size={16} />
          <div>
            <strong>Internal default route was not observed after restore.</strong>
            <p>Check the internal adapter and NetworkManager before continuing.</p>
          </div>
        </div>
      ) : null}
    </>
  );
}

function ScanTable({
  aps,
  onTarget,
}: {
  aps: WifiController["scan"] extends { aps: infer T } | null ? T : never;
  onTarget: (bssid: string, channel: number) => void;
}) {
  if (aps.length === 0) {
    return <p className="muted-note">No access points parsed from the scan.</p>;
  }
  return (
    <div className="table-wrap">
      <table className="data-table">
        <thead>
          <tr>
            <th scope="col">BSSID</th>
            <th scope="col">SSID</th>
            <th scope="col">Channel</th>
            <th scope="col">Signal</th>
            <th scope="col">Security</th>
            <th scope="col">WPS</th>
            <th scope="col">Clients</th>
            <th scope="col">Target</th>
          </tr>
        </thead>
        <tbody>
          {aps.map((ap) => (
            <tr key={ap.bssid}>
              <td className="mono">{ap.bssid}</td>
              <td className="cell-wrap">{ap.ssid || <span className="muted-note">hidden</span>}</td>
              <td className="mono">{ap.channel || UNKNOWN}</td>
              <td className="mono">{formatDbm(ap.signalDbm)}</td>
              <td>
                <Badge tone={ap.security === "Open" || ap.security === "WEP" ? "warn" : "info"}>{ap.security}</Badge>
              </td>
              <td>{ap.wps ? <Badge tone="accent">WPS</Badge> : UNKNOWN}</td>
              <td className="mono">{ap.clients}</td>
              <td>
                <button
                  type="button"
                  className="btn btn-sm"
                  disabled={!ap.channel}
                  onClick={() => onTarget(ap.bssid, ap.channel)}
                >
                  Select
                </button>
              </td>
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );
}

function HandshakeRow({
  record,
  controller,
  selected,
  onSelect,
  wordlists,
}: {
  record: HandshakeRecord;
  controller: WifiController;
  selected: boolean;
  onSelect: () => void;
  wordlists: WifiController["wordlists"];
}) {
  const [crackWordlist, setCrackWordlist] = useState(wordlists[0]?.id ?? "");
  const [craftTool, setCraftTool] = useState(record.hashType === "wpa-handshake" ? "aircrack-ng" : "hashcat");
  const [rename, setRename] = useState(record.name);
  const [destination, setDestination] = useState("");
  const statusTone = HANDSHAKE_STATUS_TONES[record.status] ?? "neutral";
  const crackTone = CRACK_STATUS_TONES[record.crackStatus] ?? "neutral";
  const wordlistId = crackWordlist || wordlists[0]?.id || "";
  return (
    <>
      <tr className={selected ? "wifi-row-selected" : undefined}>
        <td className="cell-wrap">
          <strong>{record.name}</strong>
          <div className="wifi-small-note mono">{record.id}</div>
        </td>
        <td className="mono cell-wrap">
          {record.bssid ?? UNKNOWN}
          {record.ssid ? <div className="wifi-small-note">{record.ssid}</div> : null}
        </td>
        <td className="mono">{record.channel ?? UNKNOWN}</td>
        <td>
          <Badge tone="neutral">{record.hashType}</Badge>
          <div className="wifi-small-note">
            {record.kind} · {formatBytesShort(record.sizeBytes)}
          </div>
        </td>
        <td>
          <Badge tone={statusTone}>{record.status}</Badge>
          <div className="wifi-small-note cell-wrap">{record.verifyDetail}</div>
        </td>
        <td>
          <Badge tone={crackTone}>{record.crackStatus}</Badge>
          {record.cracked && record.passphrase ? (
            <div className="wifi-small-note">
              passphrase <code>{record.passphrase}</code>
            </div>
          ) : null}
          {record.crackMessage ? <div className="wifi-small-note">{record.crackMessage}</div> : null}
        </td>
        <td>
          <div className="wifi-actions">
            <button type="button" className="btn btn-sm" disabled={controller.importing} onClick={onSelect}>
              Manage
            </button>
            <button
              type="button"
              className="btn btn-sm"
              disabled={controller.importing}
              onClick={() => {
                void controller.verifyHandshake(record.id);
              }}
            >
              Verify
            </button>
          </div>
        </td>
      </tr>
      {selected ? (
        <tr className="wifi-manage-row">
          <td colSpan={7}>
            <div className="wifi-manage-grid">
              <div className="field">
                <label htmlFor={`hs-rename-${record.id}`}>Rename</label>
                <div className="wifi-inline-form">
                  <input
                    id={`hs-rename-${record.id}`}
                    className="input"
                    value={rename}
                    onChange={(event) => setRename(event.target.value)}
                    aria-label="Handshake name"
                  />
                  <button
                    type="button"
                    className="btn btn-sm"
                    disabled={controller.importing || !rename.trim() || rename.trim() === record.name}
                    onClick={() => {
                      void controller.renameHandshake(record.id, rename.trim());
                    }}
                  >
                    Rename
                  </button>
                </div>
              </div>
              <div className="field">
                <label htmlFor={`hs-export-${record.id}`}>Export destination</label>
                <div className="wifi-inline-form">
                  <input
                    id={`hs-export-${record.id}`}
                    className="input"
                    value={destination}
                    onChange={(event) => setDestination(event.target.value)}
                    placeholder="/home/user/exports/lab.cap"
                    aria-label="Handshake export destination"
                  />
                  <button
                    type="button"
                    className="btn btn-sm"
                    disabled={controller.importing || !destination.trim()}
                    onClick={() => {
                      void controller.exportHandshake(record.id, destination.trim());
                    }}
                  >
                    Export
                  </button>
                </div>
              </div>
              <div className="field">
                <label htmlFor={`hs-crack-${record.id}`}>Crack handshake</label>
                <div className="wifi-inline-form">
                  <select
                    id={`hs-crack-${record.id}`}
                    className="input"
                    aria-label="Crack wordlist"
                    value={wordlistId}
                    onChange={(event) => setCrackWordlist(event.target.value)}
                    disabled={wordlists.length === 0}
                  >
                    {wordlists.length === 0 ? <option value="">No wordlists yet</option> : null}
                    {wordlists.map((wordlist) => (
                      <option key={wordlist.id} value={wordlist.id}>
                        {wordlist.name} ({wordlist.lineCount} lines)
                      </option>
                    ))}
                  </select>
                  <select
                    className="input"
                    aria-label="Crack tool"
                    value={craftTool}
                    onChange={(event) => setCraftTool(event.target.value)}
                  >
                    <option value="aircrack-ng">aircrack-ng</option>
                    <option value="hashcat">hashcat</option>
                  </select>
                </div>
                <div className="wifi-actions">
                  <button
                    type="button"
                    className="btn btn-sm btn-primary"
                    disabled={controller.cracking || wordlists.length === 0 || !wordlistId}
                    onClick={() => {
                      void controller.crack(record.id, wordlistId, craftTool);
                    }}
                  >
                    {controller.cracking ? "Cracking…" : "Crack"}
                  </button>
                  {controller.cracking ? (
                    <button
                      type="button"
                      className="btn btn-sm"
                      onClick={() => {
                        void controller.cancelCrack();
                      }}
                    >
                      Cancel
                    </button>
                  ) : null}
                  <button
                    type="button"
                    className="btn btn-sm"
                    disabled={controller.importing}
                    onClick={() => {
                      void controller.deleteHandshake(record.id);
                    }}
                  >
                    Delete
                  </button>
                </div>
                <span className="wifi-small-note">
                  Hash type: {record.hashType} · path: <code>{record.path}</code>
                </span>
              </div>
            </div>
          </td>
        </tr>
      ) : null}
    </>
  );
}

export function WifiPage({ controller, safetyMode, projectId, projectName, onBack }: WifiPageProps) {
  const [tab, setTab] = useState<WifiTab>("session");
  const [sharedAck, setSharedAck] = useState(false);
  const [channel, setChannel] = useState("6");
  const [bssid, setBssid] = useState("");
  const [client, setClient] = useState("");
  const [count, setCount] = useState("3");
  const [broadcast, setBroadcast] = useState(false);
  const [captureBssid, setCaptureBssid] = useState("");
  const [captureDuration, setCaptureDuration] = useState("10");
  const [wpsBssid, setWpsBssid] = useState("");
  const [wpsChannel, setWpsChannel] = useState("6");
  const [wpsDuration, setWpsDuration] = useState("15");
  const [mac, setMac] = useState("02:00:00:00:00:99");
  const [formError, setFormError] = useState("");
  const [importPath, setImportPath] = useState("");
  const [importBssid, setImportBssid] = useState("");
  const [importSsid, setImportSsid] = useState("");
  const [selectedHandshake, setSelectedHandshake] = useState<string | null>(null);
  const [wordlistPath, setWordlistPath] = useState("");
  const [wordlistName, setWordlistName] = useState("");
  const [seeds, setSeeds] = useState("Lab");
  const [generateName, setGenerateName] = useState("Generated lab list");
  const [generateDigits, setGenerateDigits] = useState(false);

  const inventory = controller.inventory;
  const session = controller.session;
  const selection = inventory?.selection ?? null;
  const adapters = inventory?.adapters ?? [];
  const active = Boolean(session?.active);
  const capabilities = capabilityMatrix(Boolean(selection || active), session);
  const selectedAdapter = selection
    ? adapters.find((adapter) => (selection ? selectedAdapterMatches(adapter, selection.identity) : false))
    : undefined;

  function selectTarget(targetBssid: string, targetChannel: number) {
    setBssid(targetBssid);
    setCaptureBssid(targetBssid);
    setWpsBssid(targetBssid);
    setChannel(String(targetChannel));
    setWpsChannel(String(targetChannel));
    setFormError("");
  }

  function parseChannel(value: string): number | null {
    const parsed = Number(value);
    const error = validateChannelInput(parsed);
    if (error) {
      setFormError(error);
      return null;
    }
    return parsed;
  }

  function handleMonitorSubmit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    setFormError("");
    const parsed = parseChannel(channel);
    if (parsed === null) return;
    void controller.enableMonitor(parsed);
  }

  function handleCapture(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    setFormError("");
    const parsedChannel = parseChannel(channel);
    if (parsedChannel === null) return;
    const seconds = Number(captureDuration);
    const durationError = validateDurationSeconds(seconds);
    if (durationError) {
      setFormError(durationError);
      return;
    }
    const target = captureBssid.trim();
    if (target) {
      const bssidError = validateBssidInput(target);
      if (bssidError) {
        setFormError(bssidError);
        return;
      }
    }
    void controller.captureNow(projectId, parsedChannel, target || null, Math.round(seconds * 1000));
  }

  function handleDeauth(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    setFormError("");
    const parsedChannel = parseChannel(channel);
    if (parsedChannel === null) return;
    const bssidError = validateBssidInput(bssid);
    if (bssidError) {
      setFormError(bssidError);
      return;
    }
    const countError = validateDeauthCount(Number(count));
    if (countError) {
      setFormError(countError);
      return;
    }
    const clientValue = client.trim();
    if (!broadcast) {
      if (!clientValue) {
        setFormError("Broadcast deauth is blocked by default; enter a client MAC or enable the broadcast checkbox explicitly.");
        return;
      }
      if (!isUnicastMac(clientValue)) {
        setFormError("Client MAC must be a unicast non-zero MAC address.");
        return;
      }
    }
    if (broadcast && clientValue) {
      setFormError("Broadcast deauth must not include a client MAC.");
      return;
    }
    void controller.deauth(
      projectId,
      normalizeMacInput(bssid) ?? bssid,
      clientValue ? normalizeMacInput(clientValue) : null,
      Number(count),
      broadcast,
      parsedChannel,
    );
  }

  function handleWps(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    setFormError("");
    const bssidError = validateBssidInput(wpsBssid);
    if (bssidError) {
      setFormError(bssidError);
      return;
    }
    const parsedChannel = parseChannel(wpsChannel);
    if (parsedChannel === null) return;
    const seconds = Number(wpsDuration);
    const durationError = validateDurationSeconds(seconds);
    if (durationError) {
      setFormError(durationError);
      return;
    }
    void controller.runWps(projectId, normalizeMacInput(wpsBssid) ?? wpsBssid, parsedChannel, Math.round(seconds * 1000));
  }

  function handleMac(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    setFormError("");
    const normalized = normalizeMacInput(mac);
    if (!normalized || !isUnicastMac(normalized)) {
      setFormError("MAC address must be a unicast non-zero address.");
      return;
    }
    void controller.changeMac(normalized);
  }

  function handleImportHandshake(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    setFormError("");
    const path = importPath.trim();
    if (!path.startsWith("/")) {
      setFormError("Handshake path must be absolute.");
      return;
    }
    const bssidValue = importBssid.trim();
    if (bssidValue) {
      const bssidError = validateBssidInput(bssidValue);
      if (bssidError) {
        setFormError(bssidError);
        return;
      }
    }
    void controller.importHandshake(
      projectId,
      path,
      bssidValue ? normalizeMacInput(bssidValue) : null,
      importSsid.trim() || null,
    );
    setImportPath("");
  }

  function handleWordlistImport(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    setFormError("");
    const path = wordlistPath.trim();
    if (!path.startsWith("/")) {
      setFormError("Wordlist path must be absolute.");
      return;
    }
    if (!wordlistName.trim()) {
      setFormError("Give the wordlist a name.");
      return;
    }
    void controller.importWordlist(path, wordlistName.trim());
    setWordlistPath("");
    setWordlistName("");
  }

  function handleWordlistGenerate(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    setFormError("");
    const words = seeds
      .split(/\r?\n/)
      .map((line) => line.trim())
      .filter(Boolean);
    if (words.length === 0) {
      setFormError("Enter at least one seed word.");
      return;
    }
    if (!generateName.trim()) {
      setFormError("Give the generated wordlist a name.");
      return;
    }
    void controller.generateWordlist(generateName.trim(), words, generateDigits);
  }

  return (
    <div className="page wifi-page">
      <PageHeader
        eyebrow="Wireless assessment"
        title="WiFi isolation"
        description={`Enroll an adapter by stable fingerprint, run monitor capture, injection-gated deauth/WPS and handshake cracking in the ${projectName} project. The internal adapter stays managed unless you explicitly choose Shared adapter.`}
        actions={
          <button type="button" className="btn" onClick={onBack}>
            <Icon name="arrow-right" size={14} className="wifi-back-icon" />
            Back
          </button>
        }
      />

      {controller.error ? (
        <ErrorBanner title="WiFi error" message={controller.error} onDismiss={controller.clearError} />
      ) : null}
      {controller.notice ? (
        <div className="wifi-notice" role="status">
          <Icon name="info" size={14} />
          <span>{controller.notice}</span>
          <button type="button" className="icon-button" aria-label="Dismiss WiFi notice" onClick={controller.clearNotice}>
            <Icon name="x" size={12} />
          </button>
        </div>
      ) : null}
      {formError ? <p className="form-error" role="alert">{formError}</p> : null}

      <div className="wifi-tabs" role="tablist" aria-label="WiFi sections">
        <button
          type="button"
          role="tab"
          aria-selected={tab === "session"}
          className={`wifi-tab${tab === "session" ? " is-active" : ""}`}
          onClick={() => setTab("session")}
        >
          Adapter & session
        </button>
        <button
          type="button"
          role="tab"
          aria-selected={tab === "handshakes"}
          className={`wifi-tab${tab === "handshakes" ? " is-active" : ""}`}
          onClick={() => setTab("handshakes")}
        >
          Handshakes <Badge tone="neutral">{controller.handshakes.length}</Badge>
        </button>
        <button
          type="button"
          role="tab"
          aria-selected={tab === "wordlists"}
          className={`wifi-tab${tab === "wordlists" ? " is-active" : ""}`}
          onClick={() => setTab("wordlists")}
        >
          Wordlists <Badge tone="neutral">{controller.wordlists.length}</Badge>
        </button>
      </div>

      {tab === "session" ? (
        <>
          <Section
            title="Adapter inventory"
            description="The internal default-route adapter can never be isolated. External USB adapters need monitor mode and set_wiphy_netns; unproven actions stay hidden."
            actions={
              <Badge tone={inventory?.helperInstalled ? "safe" : "warn"}>
                {inventory?.helperInstalled ? "helper ready" : "helper missing"}
              </Badge>
            }
          >
            {inventory === null ? (
              <p className="muted-note">Reading adapters…</p>
            ) : adapters.length === 0 ? (
              <EmptyState icon="wifi" title="No WiFi adapters" description="Connect the external USB adapter, then refresh." />
            ) : (
              <div className="table-wrap">
                <table className="data-table">
                  <thead>
                    <tr>
                      <th scope="col">Interface</th>
                      <th scope="col">Role</th>
                      <th scope="col">Phy</th>
                      <th scope="col">Driver</th>
                      <th scope="col">Permanent MAC</th>
                      <th scope="col">Capabilities</th>
                      <th scope="col">Selection</th>
                    </tr>
                  </thead>
                  <tbody>
                    {adapters.map((adapter) => (
                      <AdapterRow
                        key={`${adapter.name}-${adapter.phy}`}
                        adapter={adapter}
                        controller={controller}
                        selected={selection ? selectedAdapterMatches(adapter, selection.identity) : false}
                        sharedAck={sharedAck}
                      />
                    ))}
                  </tbody>
                </table>
              </div>
            )}
            <label className="wifi-shared-ack">
              <input
                type="checkbox"
                checked={sharedAck}
                onChange={(event) => setSharedAck(event.target.checked)}
              />
              <span>
                <strong>I understand Shared adapter mode is not isolated and may disconnect the primary WiFi link.</strong>
              </span>
            </label>
            <div className="wifi-actions wifi-refresh-row">
              <button
                type="button"
                className="btn btn-sm"
                disabled={controller.loading}
                onClick={() => {
                  void controller.refresh(projectId);
                }}
              >
                <Icon name="refresh" size={13} />
                {controller.loading ? "Refreshing…" : "Refresh inventory & status"}
              </button>
              <button
                type="button"
                className="btn btn-sm"
                disabled={controller.recovering || !inventory?.helperInstalled}
                onClick={() => {
                  void controller.recover();
                }}
              >
                Recover stale session
              </button>
              {controller.inventory?.probe ? (
                <span className="wifi-small-note">
                  Last probe: {controller.inventory.probe.injectionProven ? "injection proven" : "injection not proven"} · {formatTimestamp(controller.inventory.probe.checkedAt)}
                </span>
              ) : null}
            </div>
          </Section>

          <Section
            title="Isolation session"
            description="Start creates the crucible-attack namespace and moves the whole wiphy. Stop kills tools, returns the wiphy, restores type/MAC/NetworkManager/rfkill/regulatory state and verifies the internal default route."
            actions={
              <Badge tone={active ? (session?.shared ? "warn" : "info") : "neutral"}>
                {selection ? `${selection.shared ? "shared" : "isolated"} · ${selectedAdapter?.name ?? selection.identity.phy}` : "no adapter selected"}
              </Badge>
            }
          >
            <SessionStatus controller={controller} />
            <div className="wifi-actions wifi-session-actions">
              <button
                type="button"
                className="btn btn-primary"
                disabled={!selection || active || controller.starting || !inventory?.helperInstalled}
                onClick={() => {
                  void controller.start();
                }}
              >
                {controller.starting ? "Starting…" : "Start session"}
              </button>
              <button
                type="button"
                className="btn"
                disabled={!active || controller.stopping}
                onClick={() => {
                  void controller.stop();
                }}
              >
                {controller.stopping ? "Stopping & restoring…" : "Stop & restore"}
              </button>
            </div>
            {!selection ? (
              <p className="muted-note">Select an adapter in the inventory table to enable session start.</p>
            ) : null}
          </Section>

          {active ? (
            <>
              <Section
                title="Monitor, scan and capture"
                description="Scan uses the managed interface. Monitor mode is bound to one explicit channel; capture is bounded and writes private PCAP/CSV evidence."
                actions={
                  <Badge tone={capabilities.monitor ? "info" : "neutral"}>
                    {capabilities.monitor ? `monitor ch ${session?.channel ?? "?"}` : "managed only"}
                  </Badge>
                }
              >
                <form className="wifi-inline-form" onSubmit={handleMonitorSubmit}>
                  <div className="field">
                    <label htmlFor="wifi-channel">Channel</label>
                    <input
                      id="wifi-channel"
                      className="input wifi-input-narrow"
                      value={channel}
                      onChange={(event) => setChannel(event.target.value)}
                      inputMode="numeric"
                      autoComplete="off"
                    />
                  </div>
                  <button type="submit" className="btn" disabled={controller.starting}>
                    {controller.starting ? "Setting…" : "Enable monitor / set channel"}
                  </button>
                  {session?.phase === "isolated" || session?.shared ? (
                    <button
                      type="button"
                      className="btn"
                      disabled={controller.scanning}
                      onClick={() => {
                        void controller.scanNow(projectId);
                      }}
                    >
                      {controller.scanning ? "Scanning…" : "Scan access points"}
                    </button>
                  ) : (
                    <span className="wifi-small-note">
                      Scan needs the managed interface; stop and start a new isolated session to scan again.
                    </span>
                  )}
                </form>
                {controller.scan ? (
                  <div className="wifi-result-block">
                    <div className="wifi-result-head">
                      <strong>Access points</strong>
                      <span className="wifi-small-note">{formatTimestamp(controller.scan.scannedAt)}</span>
                    </div>
                    <ScanTable aps={controller.scan.aps} onTarget={selectTarget} />
                  </div>
                ) : null}
                {capabilities.monitor ? (
                  <form className="wifi-card-form" onSubmit={handleCapture}>
                    <h3>Capture handshake / packets</h3>
                    <p className="muted-note">
                      Runs <code>airodump-ng</code> with a scrubbed <code>LC_ALL=C.UTF-8</code> environment for a bounded duration.
                      Output stays 0600 in the local data directory and is verified with aircrack-ng.
                    </p>
                    <div className="wifi-form-grid">
                      <div className="field">
                        <label htmlFor="wifi-capture-bssid">Target BSSID (optional)</label>
                        <input
                          id="wifi-capture-bssid"
                          className="input mono"
                          value={captureBssid}
                          onChange={(event) => setCaptureBssid(event.target.value)}
                          placeholder="02:00:00:00:00:01"
                          autoComplete="off"
                        />
                      </div>
                      <div className="field">
                        <label htmlFor="wifi-capture-duration">Duration (seconds, 1–120)</label>
                        <input
                          id="wifi-capture-duration"
                          className="input"
                          value={captureDuration}
                          onChange={(event) => setCaptureDuration(event.target.value)}
                          inputMode="numeric"
                        />
                      </div>
                    </div>
                    <div className="wifi-actions">
                      <button type="submit" className="btn btn-primary" disabled={controller.capturing}>
                        {controller.capturing ? "Capturing…" : "Run capture"}
                      </button>
                      {controller.capturing ? (
                        <button
                          type="button"
                          className="btn"
                          disabled={controller.stopping}
                          onClick={() => {
                            void controller.stop();
                          }}
                        >
                          Stop capture & restore
                        </button>
                      ) : null}
                    </div>
                    {controller.capture ? (
                      <div className="wifi-result-block">
                        <div className="wifi-result-head">
                          <strong>Capture {controller.capture.handshake.id}</strong>
                          <Badge tone={HANDSHAKE_STATUS_TONES[controller.capture.handshake.status] ?? "neutral"}>
                            {controller.capture.handshake.status}
                          </Badge>
                        </div>
                        <p className="wifi-small-note">
                          {controller.capture.handshake.verifyDetail} · {controller.capture.snapshot.aps.length} APs · {controller.capture.snapshot.clients.length} clients · {formatBytesShort(controller.capture.handshake.sizeBytes)}
                        </p>
                        <button type="button" className="btn btn-sm" onClick={() => setTab("handshakes")}>
                          Open handshakes
                        </button>
                      </div>
                    ) : null}
                  </form>
                ) : null}
              </Section>

              {capabilities.monitor ? (
                <Section
                  title="Injection probe"
                  description="One bounded aireplay-ng --test on the isolated interface. Deauth and WPS stay hidden until this probe passes."
                  actions={
                    <Badge tone={capabilities.injection ? "safe" : "neutral"}>
                      {capabilities.injection ? "injection proven" : "not proven"}
                    </Badge>
                  }
                >
                  <div className="wifi-actions">
                    <button
                      type="button"
                      className="btn"
                      disabled={controller.probing}
                      onClick={() => {
                        void controller.probe();
                      }}
                    >
                      {controller.probing ? "Probing…" : "Run injection probe"}
                    </button>
                  </div>
                  {session?.injectionProven ? (
                    <p className="muted-note">Injection is proven for this session. Deauth and WPS are available only in Destructive Safety Mode.</p>
                  ) : (
                    <p className="muted-note">If the probe does not prove injection, deauth and WPS are not shown.</p>
                  )}
                </Section>
              ) : null}

              {capabilities.injection ? (
                <>
                  <Section
                    title="Targeted deauth"
                    description="One explicit BSSID, bounded frame count, fixed channel. Broadcast is blocked by default and requires the explicit checkbox."
                    actions={<Badge tone={safetyMode === "destructive" ? "danger" : "neutral"}>Destructive gate</Badge>}
                  >
                    {safetyMode !== "destructive" ? (
                      <p className="muted-note">Deauth requires global Safety Mode Destructive; switch the Safety Mode badge first.</p>
                    ) : (
                      <form className="wifi-card-form" onSubmit={handleDeauth}>
                        <div className="wifi-form-grid">
                          <div className="field">
                            <label htmlFor="wifi-deauth-bssid">Target BSSID</label>
                            <input
                              id="wifi-deauth-bssid"
                              className="input mono"
                              value={bssid}
                              onChange={(event) => setBssid(event.target.value)}
                              placeholder="02:00:00:00:00:01"
                              autoComplete="off"
                            />
                          </div>
                          <div className="field">
                            <label htmlFor="wifi-deauth-client">Client MAC (required unless broadcast)</label>
                            <input
                              id="wifi-deauth-client"
                              className="input mono"
                              value={client}
                              onChange={(event) => setClient(event.target.value)}
                              placeholder="02:00:00:00:00:02"
                              autoComplete="off"
                            />
                          </div>
                          <div className="field">
                            <label htmlFor="wifi-deauth-count">Frame count (1–32)</label>
                            <input
                              id="wifi-deauth-count"
                              className="input"
                              value={count}
                              onChange={(event) => setCount(event.target.value)}
                              inputMode="numeric"
                            />
                          </div>
                        </div>
                        <label className="wifi-shared-ack">
                          <input
                            type="checkbox"
                            checked={broadcast}
                            onChange={(event) => setBroadcast(event.target.checked)}
                          />
                          <span>Send broadcast deauth (affects every client of this BSSID; off by default).</span>
                        </label>
                        <div className="wifi-actions">
                          <button type="submit" className="btn btn-primary" disabled={controller.deauthing}>
                            {controller.deauthing ? "Sending…" : "Run targeted deauth"}
                          </button>
                        </div>
                        {controller.deauthResult ? (
                          <pre className="wifi-console" aria-label="Deauth output">
                            {[controller.deauthResult.stdout, controller.deauthResult.stderr].filter(Boolean).join("\n") || "Deauth command finished."}
                          </pre>
                        ) : null}
                      </form>
                    )}
                  </Section>

                  <Section
                    title="WPS engine"
                    description="Bounded WPS exchange on the isolated interface. Events are emitted as CRUCIBLE JSON; recovered PIN/PSK material is redacted and never stored."
                    actions={<Badge tone={safetyMode === "destructive" ? "danger" : "neutral"}>Destructive gate</Badge>}
                  >
                    {safetyMode !== "destructive" ? (
                      <p className="muted-note">WPS requires global Safety Mode Destructive; switch the Safety Mode badge first.</p>
                    ) : (
                      <form className="wifi-card-form" onSubmit={handleWps}>
                        <div className="wifi-form-grid">
                          <div className="field">
                            <label htmlFor="wifi-wps-bssid">Target BSSID</label>
                            <input
                              id="wifi-wps-bssid"
                              className="input mono"
                              value={wpsBssid}
                              onChange={(event) => setWpsBssid(event.target.value)}
                              placeholder="02:00:00:00:00:01"
                              autoComplete="off"
                            />
                          </div>
                          <div className="field">
                            <label htmlFor="wifi-wps-channel">Channel</label>
                            <input
                              id="wifi-wps-channel"
                              className="input wifi-input-narrow"
                              value={wpsChannel}
                              onChange={(event) => setWpsChannel(event.target.value)}
                              inputMode="numeric"
                            />
                          </div>
                          <div className="field">
                            <label htmlFor="wifi-wps-duration">Duration (seconds, 1–120)</label>
                            <input
                              id="wifi-wps-duration"
                              className="input"
                              value={wpsDuration}
                              onChange={(event) => setWpsDuration(event.target.value)}
                              inputMode="numeric"
                            />
                          </div>
                        </div>
                        <div className="wifi-actions">
                          <button type="submit" className="btn btn-primary" disabled={controller.wpsing}>
                            {controller.wpsing ? "Running WPS…" : "Run WPS exchange"}
                          </button>
                        </div>
                        {controller.wpsResult ? (
                          <div className="wifi-result-block">
                            <div className="wifi-result-head">
                              <strong>WPS result</strong>
                              <Badge tone={controller.wpsResult.status === "vulnerable" ? "danger" : "neutral"}>
                                {controller.wpsResult.status}
                              </Badge>
                            </div>
                            <p className="wifi-small-note">{controller.wpsResult.detail}</p>
                            <pre className="wifi-console" aria-label="WPS CRUCIBLE events">
                              {controller.wpsResult.eventLines.join("\n")}
                            </pre>
                          </div>
                        ) : null}
                      </form>
                    )}
                  </Section>
                </>
              ) : null}

              <Section
                title="MAC changer"
                description="Change and restore the attack interface MAC. Shared mode requires a proven monitor and injection probe."
                actions={<Badge tone="neutral">restored on stop</Badge>}
              >
                {session?.shared && !sharedMacAllowed(true, capabilities) ? (
                  <p className="muted-note">Shared adapter MAC changes are hidden until the monitor and injection probe pass.</p>
                ) : (
                  <form className="wifi-inline-form" onSubmit={handleMac}>
                    <div className="field">
                      <label htmlFor="wifi-mac">New MAC</label>
                      <input
                        id="wifi-mac"
                        className="input mono"
                        value={mac}
                        onChange={(event) => setMac(event.target.value)}
                        autoComplete="off"
                      />
                    </div>
                    <button type="submit" className="btn" disabled={controller.macChanging}>
                      {controller.macChanging ? "Changing…" : "Change MAC"}
                    </button>
                  </form>
                )}
              </Section>
            </>
          ) : null}
        </>
      ) : null}

      {tab === "handshakes" ? (
        <>
          <Section
            title="Stored handshakes"
            description="Private 0600 storage under the local data directory. Verify, rename, export without overwriting, or crack against a stored wordlist; cracked state persists."
            actions={<Badge tone="neutral">{controller.handshakes.length} stored</Badge>}
          >
            {controller.handshakes.length === 0 ? (
              <EmptyState icon="key" title="No handshakes yet" description="Capture on the session tab or import an existing cap, pcapng, hccapx or 22000 hash." />
            ) : (
              <div className="table-wrap">
                <table className="data-table">
                  <thead>
                    <tr>
                      <th scope="col">Name</th>
                      <th scope="col">Network</th>
                      <th scope="col">Ch</th>
                      <th scope="col">Type</th>
                      <th scope="col">Verification</th>
                      <th scope="col">Cracked</th>
                      <th scope="col">Actions</th>
                    </tr>
                  </thead>
                  <tbody>
                    {controller.handshakes.map((record) => (
                      <HandshakeRow
                        key={record.id}
                        record={record}
                        controller={controller}
                        selected={selectedHandshake === record.id}
                        onSelect={() => setSelectedHandshake(selectedHandshake === record.id ? null : record.id)}
                        wordlists={controller.wordlists}
                      />
                    ))}
                  </tbody>
                </table>
              </div>
            )}
          </Section>

          <Section title="Import handshake" description="One local file copied into private storage with a new ID; existing files are never overwritten.">
            <form className="wifi-card-form" onSubmit={handleImportHandshake}>
              <div className="wifi-form-grid">
                <div className="field">
                  <label htmlFor="hs-import-path">File path (absolute)</label>
                  <input
                    id="hs-import-path"
                    className="input mono"
                    value={importPath}
                    onChange={(event) => setImportPath(event.target.value)}
                    placeholder="/home/user/captures/lab.cap"
                    autoComplete="off"
                  />
                </div>
                <div className="field">
                  <label htmlFor="hs-import-bssid">BSSID (optional)</label>
                  <input
                    id="hs-import-bssid"
                    className="input mono"
                    value={importBssid}
                    onChange={(event) => setImportBssid(event.target.value)}
                    placeholder="02:00:00:00:00:01"
                    autoComplete="off"
                  />
                </div>
                <div className="field">
                  <label htmlFor="hs-import-ssid">SSID label (optional)</label>
                  <input
                    id="hs-import-ssid"
                    className="input"
                    value={importSsid}
                    onChange={(event) => setImportSsid(event.target.value)}
                    placeholder="Lab network"
                    autoComplete="off"
                  />
                </div>
              </div>
              <div className="wifi-actions">
                <button type="submit" className="btn btn-primary" disabled={controller.importing}>
                  {controller.importing ? "Importing…" : "Import handshake"}
                </button>
              </div>
            </form>
          </Section>

          {controller.crackResult ? (
            <Section title="Latest crack result" description="Result persisted on the handshake and in crack history.">
              <p className="muted-note">
                {controller.crackResult.handshake.name}: {controller.crackResult.run.status} · {controller.crackResult.run.message}
              </p>
            </Section>
          ) : null}
        </>
      ) : null}

      {tab === "wordlists" ? (
        <>
          <Section
            title="Wordlists"
            description="Private 0600 local wordlists. Import normalizes UTF-8 lines and dedupes; generation expands seed words with optional 4-digit suffixes."
            actions={<Badge tone="neutral">{controller.wordlists.length} stored</Badge>}
          >
            {controller.wordlists.length === 0 ? (
              <EmptyState icon="folder" title="No wordlists yet" description="Import a local wordlist or generate one from seeds." />
            ) : (
              <div className="table-wrap">
                <table className="data-table">
                  <thead>
                    <tr>
                      <th scope="col">Name</th>
                      <th scope="col">Lines</th>
                      <th scope="col">Size</th>
                      <th scope="col">Source</th>
                      <th scope="col">Created</th>
                      <th scope="col">Actions</th>
                    </tr>
                  </thead>
                  <tbody>
                    {controller.wordlists.map((wordlist) => (
                      <tr key={wordlist.id}>
                        <td className="cell-wrap">
                          <strong>{wordlist.name}</strong>
                          <div className="wifi-small-note mono">{wordlist.id}</div>
                        </td>
                        <td className="mono">{wordlist.lineCount}</td>
                        <td className="mono">{formatBytesShort(wordlist.sizeBytes)}</td>
                        <td>{wordlist.source}</td>
                        <td>{formatTimestamp(wordlist.createdAt)}</td>
                        <td>
                          <div className="wifi-actions">
                            <button
                              type="button"
                              className="btn btn-sm"
                              disabled={controller.importing}
                              onClick={() => {
                                void controller.previewWordlist(wordlist.id);
                              }}
                            >
                              Preview
                            </button>
                            <button
                              type="button"
                              className="btn btn-sm"
                              disabled={controller.importing}
                              onClick={() => {
                                void controller.deleteWordlist(wordlist.id);
                              }}
                            >
                              Delete
                            </button>
                          </div>
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            )}
            {controller.preview ? (
              <div className="wifi-result-block">
                <div className="wifi-result-head">
                  <strong>Preview</strong>
                  <Badge tone="neutral">{controller.preview.lines.length} lines shown</Badge>
                </div>
                <pre className="wifi-console">{controller.preview.lines.join("\n") || "(empty)"}</pre>
              </div>
            ) : null}
          </Section>

          <Section title="Import wordlist" description="Absolute local path, UTF-8, up to 64 MiB; stored normalized 0600.">
            <form className="wifi-card-form" onSubmit={handleWordlistImport}>
              <div className="wifi-form-grid">
                <div className="field">
                  <label htmlFor="wl-import-path">File path (absolute)</label>
                  <input
                    id="wl-import-path"
                    className="input mono"
                    value={wordlistPath}
                    onChange={(event) => setWordlistPath(event.target.value)}
                    placeholder="/home/user/wordlists/lab.txt"
                    autoComplete="off"
                  />
                </div>
                <div className="field">
                  <label htmlFor="wl-import-name">Name</label>
                  <input
                    id="wl-import-name"
                    className="input"
                    value={wordlistName}
                    onChange={(event) => setWordlistName(event.target.value)}
                    placeholder="Lab words"
                    autoComplete="off"
                  />
                </div>
              </div>
              <div className="wifi-actions">
                <button type="submit" className="btn btn-primary" disabled={controller.importing}>
                  Import wordlist
                </button>
              </div>
            </form>
          </Section>

          <Section title="Generate wordlist" description="Seed words expand to original, lowercase, capitalized and uppercase forms; optional digits append 0000–9999 (bounded to 50,000 entries).">
            <form className="wifi-card-form" onSubmit={handleWordlistGenerate}>
              <div className="wifi-form-grid">
                <div className="field">
                  <label htmlFor="wl-generate-name">Name</label>
                  <input
                    id="wl-generate-name"
                    className="input"
                    value={generateName}
                    onChange={(event) => setGenerateName(event.target.value)}
                    autoComplete="off"
                  />
                </div>
                <div className="field">
                  <label htmlFor="wl-generate-seeds">Seed words (one per line)</label>
                  <textarea
                    id="wl-generate-seeds"
                    className="input wifi-textarea"
                    value={seeds}
                    onChange={(event) => setSeeds(event.target.value)}
                    rows={3}
                  />
                </div>
              </div>
              <label className="wifi-shared-ack">
                <input
                  type="checkbox"
                  checked={generateDigits}
                  onChange={(event) => setGenerateDigits(event.target.checked)}
                />
                <span>Append four-digit suffixes (0000–9999) to each lowercase seed.</span>
              </label>
              <div className="wifi-actions">
                <button type="submit" className="btn btn-primary" disabled={controller.importing}>
                  Generate wordlist
                </button>
              </div>
            </form>
          </Section>
        </>
      ) : null}
    </div>
  );
}
