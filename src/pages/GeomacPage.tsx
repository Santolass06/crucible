import { useState } from "react";
import { Badge } from "../components/Badge";
import { EmptyState } from "../components/EmptyState";
import { ErrorBanner } from "../components/ErrorBanner";
import { Icon } from "../components/Icon";
import { PageHeader } from "../components/PageHeader";
import { Section } from "../components/Section";
import { formatTimestamp } from "../features/cve/model";
import {
  GEOMAC_CATEGORIES,
  categoryLabel,
  categoryTone,
  filterGeomacPins,
  formatBytesShort,
  formatCoordinates,
  pinSearchSummary,
  projectToMap,
  validatePinForm,
  validateWlocInput,
  type PinFormValues,
} from "../features/geomac/model";
import { WORLD_HEIGHT, WORLD_PATH, WORLD_WIDTH } from "../features/geomac/world";
import type { GeomacController } from "../features/geomac/useGeomac";
import "./geomac.css";

type GeomacPageProps = {
  controller: GeomacController;
  projectId: string;
  projectName: string;
  onBack: () => void;
};

const EMPTY_FORM: PinFormValues = {
  label: "",
  bssid: "",
  latitude: "",
  longitude: "",
  category: "manual",
  accuracy: "",
  notes: "",
};

const GRID_LONGITUDES = [-120, -60, 0, 60, 120];
const GRID_LATITUDES = [-60, -30, 0, 30, 60];

export function GeomacPage({ controller, projectId, projectName, onBack }: GeomacPageProps) {
  const [query, setQuery] = useState("");
  const [category, setCategory] = useState("");
  const [crackedOnly, setCrackedOnly] = useState(false);
  const [selectedPinId, setSelectedPinId] = useState<string | null>(null);
  const [form, setForm] = useState<PinFormValues>(EMPTY_FORM);
  const [formError, setFormError] = useState("");
  const [importText, setImportText] = useState("");
  const [wlocBssid, setWlocBssid] = useState("");
  const [wlocLabel, setWlocLabel] = useState("");
  const [wlocError, setWlocError] = useState("");
  const [exportFormat, setExportFormat] = useState<"kml" | "csv">("kml");
  const [includeAddresses, setIncludeAddresses] = useState(false);

  const visiblePins = filterGeomacPins(controller.pins, { query, category, crackedOnly });
  const selectedPin =
    controller.pins.find((pin) => pin.id === selectedPinId) ??
    visiblePins.find((pin) => pin.id === selectedPinId) ??
    null;

  function updateForm<K extends keyof PinFormValues>(field: K, value: PinFormValues[K]) {
    setForm((current) => ({ ...current, [field]: value }));
  }

  async function submitPin() {
    setFormError("");
    const validated = validatePinForm(form);
    if (!validated.pin) {
      setFormError(validated.error ?? "Check the pin fields.");
      return;
    }
    const added = await controller.addPin(projectId, {
      label: validated.pin.label,
      bssid: validated.pin.bssid,
      latitude: validated.pin.latitude,
      longitude: validated.pin.longitude,
      category: validated.pin.category,
      accuracyM: validated.pin.accuracyM,
      notes: validated.pin.notes,
    });
    if (added) {
      setForm(EMPTY_FORM);
    }
  }

  async function submitWloc() {
    setWlocError("");
    const problem = validateWlocInput(wlocBssid);
    if (problem) {
      setWlocError(problem);
      return;
    }
    await controller.wlocLookup(projectId, wlocBssid, wlocLabel || null);
  }

  async function submitImport() {
    if (!importText.trim()) {
      setFormError("");
      return;
    }
    await controller.importJson(projectId, importText);
  }

  return (
    <div className="page geomac-page tools-page">
      <PageHeader
        eyebrow="Wireless assessment"
        title="GeoMac"
        description={`Local map pins for wardriving, WLoc lookups and cracked handshakes in the ${projectName} project. Pins stay local; KML and CSV exports mask BSSIDs unless you opt in.`}
        actions={
          <button type="button" className="btn" onClick={onBack}>
            <Icon name="arrow-right" size={14} className="geomac-back-icon" />
            Back
          </button>
        }
      />

      {controller.error ? (
        <ErrorBanner title="GeoMac error" message={controller.error} onDismiss={controller.clearMessages} />
      ) : null}
      {formError ? (
        <ErrorBanner title="Check the form" message={formError} onDismiss={() => setFormError("")} />
      ) : null}
      {controller.notice ? (
        <div className="notice" role="status">
          <Icon name="info" size={14} />
          <span>{controller.notice}</span>
        </div>
      ) : null}

      <Section
        title="Map and pins"
        description="Offline SVG world map (no tile requests, no network leakage). The accessible table below carries the same pins as the map."
        actions={
          <>
            <Badge tone="neutral">{pinSearchSummary(visiblePins)}</Badge>
            <button
              type="button"
              className="btn btn-sm"
              onClick={() => void controller.refresh(projectId)}
              disabled={controller.loading || controller.busy}
            >
              <Icon name="refresh" size={13} />
              Refresh
            </button>
          </>
        }
      >
        <div className="geomac-filters">
          <div className="field">
            <label htmlFor="geomac-search">Search pins</label>
            <input
              id="geomac-search"
              className="input"
              value={query}
              onChange={(event) => setQuery(event.target.value)}
              placeholder="Label, notes, masked BSSID"
            />
          </div>
          <div className="field">
            <label htmlFor="geomac-category-filter">Filter category</label>
            <select
              id="geomac-category-filter"
              className="input"
              value={category}
              onChange={(event) => setCategory(event.target.value)}
            >
              <option value="">All categories</option>
              {GEOMAC_CATEGORIES.map((item) => (
                <option key={item.id} value={item.id}>
                  {item.label}
                </option>
              ))}
            </select>
          </div>
          <label className="tool-check geomac-check">
            <input
              type="checkbox"
              checked={crackedOnly}
              onChange={(event) => setCrackedOnly(event.target.checked)}
            />
            Cracked handshakes and Pixie results only
          </label>
        </div>

        {controller.pins.length === 0 && !controller.loading ? (
          <EmptyState
            icon="map"
            title="No GeoMac pins yet"
            description="Add a coordinate manually, import a GeoMac JSON export, or run an explicit Apple WLoc BSSID lookup."
          />
        ) : (
          <div className="geomac-layout">
            <div className="geomac-map-wrap">
              <svg
                className="geomac-map"
                viewBox={`0 0 ${WORLD_WIDTH} ${WORLD_HEIGHT}`}
                role="img"
                aria-label="World map with GeoMac pins"
              >
                <rect x="0" y="0" width={WORLD_WIDTH} height={WORLD_HEIGHT} className="geomac-ocean" />
                {GRID_LONGITUDES.map((longitude) => {
                  const { x } = projectToMap(0, longitude);
                  return (
                    <line
                      key={`lon-${longitude}`}
                      x1={x}
                      x2={x}
                      y1={0}
                      y2={WORLD_HEIGHT}
                      className="geomac-grid"
                    />
                  );
                })}
                {GRID_LATITUDES.map((latitude) => {
                  const { y } = projectToMap(latitude, 0);
                  return (
                    <line
                      key={`lat-${latitude}`}
                      x1={0}
                      x2={WORLD_WIDTH}
                      y1={y}
                      y2={y}
                      className="geomac-grid"
                    />
                  );
                })}
                <path d={WORLD_PATH} className="geomac-land" />
                {visiblePins.map((pin) => {
                  const point = projectToMap(pin.latitude, pin.longitude);
                  const active = pin.id === selectedPin?.id;
                  return (
                    <g
                      key={pin.id}
                      className={`geomac-pin${active ? " is-selected" : ""}`}
                      role="button"
                      tabIndex={0}
                      aria-label={`Map pin: ${pin.label}`}
                      onClick={() => setSelectedPinId(pin.id)}
                      onKeyDown={(event) => {
                        if (event.key === "Enter" || event.key === " ") {
                          event.preventDefault();
                          setSelectedPinId(pin.id);
                        }
                      }}
                    >
                      <title>
                        {pin.label} · {formatCoordinates(pin.latitude, pin.longitude)}
                      </title>
                      {active ? <circle cx={point.x} cy={point.y} r={11} className="geomac-pin-ring" /> : null}
                      <circle cx={point.x} cy={point.y} r={6} className="geomac-pin-dot" />
                    </g>
                  );
                })}
              </svg>
              <p className="muted-note geomac-map-note">
                {visiblePins.length} of {controller.pins.length} pin(s) shown on the offline 720×360 equirectangular map.
              </p>
            </div>
            <aside className="geomac-selected" aria-label="Selected pin details">
              {selectedPin ? (
                <>
                  <header>
                    <div>
                      <h3>{selectedPin.label}</h3>
                      <Badge tone={categoryTone(selectedPin.category)}>{categoryLabel(selectedPin.category)}</Badge>
                    </div>
                    <button
                      type="button"
                      className="btn btn-sm"
                      onClick={() => setSelectedPinId(null)}
                    >
                      Clear
                    </button>
                  </header>
                  <dl className="kv-list">
                    <div>
                      <dt>Coordinates</dt>
                      <dd className="mono">{formatCoordinates(selectedPin.latitude, selectedPin.longitude)}</dd>
                    </div>
                    <div>
                      <dt>BSSID</dt>
                      <dd className="mono">{selectedPin.bssidMasked ?? "Not set"}</dd>
                    </div>
                    <div>
                      <dt>Source</dt>
                      <dd>{selectedPin.source}</dd>
                    </div>
                    <div>
                      <dt>Accuracy</dt>
                      <dd>{selectedPin.accuracyM != null ? `${selectedPin.accuracyM} m` : "Not reported"}</dd>
                    </div>
                    <div>
                      <dt>Created</dt>
                      <dd>{formatTimestamp(selectedPin.createdAt)}</dd>
                    </div>
                    <div>
                      <dt>Notes</dt>
                      <dd>{selectedPin.notes || "—"}</dd>
                    </div>
                  </dl>
                  <button
                    type="button"
                    className="btn btn-danger btn-sm"
                    onClick={() => void controller.deletePin(projectId, selectedPin.id)}
                    disabled={controller.busy}
                  >
                    Delete pin
                  </button>
                </>
              ) : (
                <p className="muted-note">
                  Select a pin on the map or in the table to see coordinates, masked BSSID, accuracy and notes.
                </p>
              )}
            </aside>
          </div>
        )}

        {controller.pins.length > 0 ? (
          <div className="table-wrap geomac-table">
            <table className="data-table">
              <thead>
                <tr>
                  <th scope="col">Label</th>
                  <th scope="col">Category</th>
                  <th scope="col">Coordinates</th>
                  <th scope="col">BSSID</th>
                  <th scope="col">Source</th>
                  <th scope="col">Action</th>
                </tr>
              </thead>
              <tbody>
                {visiblePins.map((pin) => (
                  <tr key={pin.id} className={pin.id === selectedPin?.id ? "is-selected-row" : undefined}>
                    <td>{pin.label}</td>
                    <td>
                      <Badge tone={categoryTone(pin.category)}>{categoryLabel(pin.category)}</Badge>
                    </td>
                    <td className="mono">{formatCoordinates(pin.latitude, pin.longitude)}</td>
                    <td className="mono">{pin.bssidMasked ?? "—"}</td>
                    <td>{pin.source}</td>
                    <td>
                      <div className="geomac-row-actions">
                        <button
                          type="button"
                          className="btn btn-sm"
                          onClick={() => setSelectedPinId(pin.id)}
                        >
                          Select
                        </button>
                        <button
                          type="button"
                          className="btn btn-sm"
                          aria-label={`Delete ${pin.label}`}
                          onClick={() => void controller.deletePin(projectId, pin.id)}
                          disabled={controller.busy}
                        >
                          Delete
                        </button>
                      </div>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
            {visiblePins.length === 0 ? (
              <p className="muted-note">No pins match the current filters.</p>
            ) : null}
          </div>
        ) : null}
      </Section>

      <Section
        title="Add pin manually"
        description="Coordinates and labels are validated in the browser and again in Rust before a private local row is stored."
      >
        <div className="geomac-form-grid">
          <div className="field">
            <label htmlFor="geomac-label">Label</label>
            <input
              id="geomac-label"
              className="input"
              value={form.label}
              onChange={(event) => updateForm("label", event.target.value)}
              placeholder="Office AP"
            />
          </div>
          <div className="field">
            <label htmlFor="geomac-category">Category</label>
            <select
              id="geomac-category"
              className="input"
              value={form.category}
              onChange={(event) => updateForm("category", event.target.value)}
            >
              {GEOMAC_CATEGORIES.filter((item) => item.id !== "import").map((item) => (
                <option key={item.id} value={item.id}>
                  {item.label}
                </option>
              ))}
            </select>
          </div>
          <div className="field">
            <label htmlFor="geomac-latitude">Latitude</label>
            <input
              id="geomac-latitude"
              className="input"
              value={form.latitude}
              onChange={(event) => updateForm("latitude", event.target.value)}
              placeholder="38.7223"
              inputMode="decimal"
            />
          </div>
          <div className="field">
            <label htmlFor="geomac-longitude">Longitude</label>
            <input
              id="geomac-longitude"
              className="input"
              value={form.longitude}
              onChange={(event) => updateForm("longitude", event.target.value)}
              placeholder="-9.1393"
              inputMode="decimal"
            />
          </div>
          <div className="field">
            <label htmlFor="geomac-bssid">BSSID (optional)</label>
            <input
              id="geomac-bssid"
              className="input mono"
              value={form.bssid}
              onChange={(event) => updateForm("bssid", event.target.value)}
              placeholder="AA:BB:CC:DD:EE:FF"
              autoComplete="off"
            />
          </div>
          <div className="field">
            <label htmlFor="geomac-accuracy">Accuracy in metres (optional)</label>
            <input
              id="geomac-accuracy"
              className="input"
              value={form.accuracy}
              onChange={(event) => updateForm("accuracy", event.target.value)}
              placeholder="35"
              inputMode="numeric"
            />
          </div>
          <div className="field geomac-wide">
            <label htmlFor="geomac-notes">Notes (optional)</label>
            <input
              id="geomac-notes"
              className="input"
              value={form.notes}
              onChange={(event) => updateForm("notes", event.target.value)}
              placeholder="Owner, channel, evidence"
            />
          </div>
        </div>
        <div className="geomac-form-actions">
          <button type="button" className="btn btn-primary" onClick={() => void submitPin()} disabled={controller.busy}>
            Add pin
          </button>
          <button type="button" className="btn" onClick={() => setForm(EMPTY_FORM)} disabled={controller.busy}>
            Clear form
          </button>
        </div>
      </Section>

      <Section
        title="Apple WLoc lookup"
        description="Explicit, single-BSSID lookup through curl over HTTPS. Apple WLoc is undocumented and may return no location; a successful match creates a lookup pin locally."
        actions={<Badge tone="warn">External request on action</Badge>}
      >
        <div className="inline-warning" role="note">
          <Icon name="triangle-alert" size={16} />
          <span>
            Clicking Look up BSSID sends this BSSID to <code>gs-loc.apple.com</code> over TLS via curl. Nothing is
            looked up automatically, no background geolocation runs, and only the returned coordinates are stored.
          </span>
        </div>
        <div className="geomac-form-grid">
          <div className="field">
            <label htmlFor="geomac-wloc-bssid">BSSID</label>
            <input
              id="geomac-wloc-bssid"
              className="input mono"
              value={wlocBssid}
              onChange={(event) => setWlocBssid(event.target.value)}
              placeholder="AA:BB:CC:DD:EE:FF"
              autoComplete="off"
            />
          </div>
          <div className="field">
            <label htmlFor="geomac-wloc-label">Pin label (optional)</label>
            <input
              id="geomac-wloc-label"
              className="input"
              value={wlocLabel}
              onChange={(event) => setWlocLabel(event.target.value)}
              placeholder="Office AP"
            />
          </div>
        </div>
        {wlocError ? <p className="geomac-error">{wlocError}</p> : null}
        <div className="geomac-form-actions">
          <button type="button" className="btn" onClick={() => void submitWloc()} disabled={controller.busy}>
            Look up BSSID
          </button>
        </div>
        {controller.wlocResult ? (
          <div className="geomac-result" role="status">
            <Badge tone={controller.wlocResult.found ? "safe" : "warn"}>
              {controller.wlocResult.found ? "Location found" : "Not found"}
            </Badge>
            <span>{controller.wlocResult.message}</span>
            {controller.wlocResult.pin ? (
              <span className="mono">
                {controller.wlocResult.pin.label} · {formatCoordinates(controller.wlocResult.pin.latitude, controller.wlocResult.pin.longitude)}
              </span>
            ) : null}
          </div>
        ) : null}
      </Section>

      <Section
        title="Import pins"
        description="Paste a Crucible GeoMac JSON object ({ schema: crucible.geomac/v1, pins: [...] }) or a plain array. All entries are validated before any row is inserted; duplicates are skipped."
      >
        <div className="field">
          <label htmlFor="geomac-import">GeoMac JSON</label>
          <textarea
            id="geomac-import"
            className="input geomac-textarea"
            value={importText}
            onChange={(event) => setImportText(event.target.value)}
            rows={5}
            placeholder='[{"label":"Office","bssid":"AA:BB:CC:DD:EE:FF","lat":38.7223,"lon":-9.1393,"category":"lookup"}]'
            spellCheck={false}
          />
        </div>
        <div className="geomac-form-actions">
          <button type="button" className="btn" onClick={() => void submitImport()} disabled={controller.busy || !importText.trim()}>
            Import JSON
          </button>
          <button type="button" className="btn" onClick={() => setImportText("")} disabled={controller.busy}>
            Clear JSON
          </button>
        </div>
        {controller.importResult ? (
          <div className="geomac-result" role="status">
            <Badge tone="info">Imported {controller.importResult.imported}</Badge>
            <span>
              Skipped {controller.importResult.skippedDuplicates} duplicate(s); {controller.importResult.total} new total in
              this import.
            </span>
          </div>
        ) : null}
      </Section>

      <Section
        title="Export KML or CSV"
        description="Exports are written as private 0600 files under the app reports directory. BSSID addresses are masked unless you explicitly include them."
        actions={
          <Badge tone={includeAddresses ? "warn" : "safe"} icon="shield">
            {includeAddresses ? "Full addresses included" : "Addresses masked"}
          </Badge>
        }
      >
        <div className="geomac-export-row">
          <div className="field">
            <label htmlFor="geomac-export-format">Format</label>
            <select
              id="geomac-export-format"
              className="input"
              value={exportFormat}
              onChange={(event) => setExportFormat(event.target.value as "kml" | "csv")}
            >
              <option value="kml">KML</option>
              <option value="csv">CSV</option>
            </select>
          </div>
          <label className="tool-check">
            <input
              type="checkbox"
              checked={includeAddresses}
              onChange={(event) => setIncludeAddresses(event.target.checked)}
            />
            Include full BSSIDs in the export (off by default)
          </label>
          <button
            type="button"
            className="btn btn-primary"
            onClick={() => void controller.exportPins(projectId, exportFormat, includeAddresses)}
            disabled={controller.busy || controller.pins.length === 0}
          >
            Export {exportFormat.toUpperCase()}
          </button>
        </div>
        {controller.exportResult ? (
          <div className="geomac-export-result" role="status">
            <dl className="kv-list">
              <div>
                <dt>File</dt>
                <dd className="mono">{controller.exportResult.path}</dd>
              </div>
              <div>
                <dt>Pins</dt>
                <dd>{controller.exportResult.pinCount}</dd>
              </div>
              <div>
                <dt>Size</dt>
                <dd>{formatBytesShort(controller.exportResult.bytes)}</dd>
              </div>
              <div>
                <dt>SHA-256</dt>
                <dd className="mono">{controller.exportResult.sha256.slice(0, 16)}…</dd>
              </div>
              <div>
                <dt>Addresses</dt>
                <dd>{controller.exportResult.redacted ? "Masked" : "Full BSSIDs included"}</dd>
              </div>
            </dl>
            <pre className="geomac-preview" aria-label="Export preview">
              {controller.exportResult.preview}
            </pre>
          </div>
        ) : null}
      </Section>
    </div>
  );
}
