import { useRef, useState } from "react";
import { Badge } from "../components/Badge";
import { EmptyState } from "../components/EmptyState";
import { ErrorBanner } from "../components/ErrorBanner";
import { Icon } from "../components/Icon";
import { PageHeader } from "../components/PageHeader";
import { SAFETY_ICONS, SAFETY_LABELS } from "../components/safety";
import { Section } from "../components/Section";
import type { SafetyMode } from "../features/safety/model";
import type { LabController } from "../features/lab/useLab";
import {
  canStartVariant,
  destructiveLabel,
  destructiveTone,
  filterLabs,
  formatLimits,
  imageDigestLabel,
  imagePlanStatus,
  imageReviewChecklist,
  LAB_LOCAL_NOTE,
  LAB_MSF_NOTE,
  LAB_SAFETY_NOTE,
  progressItems,
  resultLabel,
  statusLabel,
  trackOptions,
  variantLabel,
} from "../features/lab/model";
import type {
  LabImagePlan,
  LabPackageExportResult,
  LabPackagePreview,
  LabSessionView,
} from "../platform/api";
import { useTerminalSession } from "../platform/terminal-effects";
import "@xterm/xterm/css/xterm.css";
import "./terminal.css";
import "./lab.css";

type LabPageProps = {
  controller: LabController;
  safetyMode: SafetyMode;
  projectId: string;
  projectName: string;
  onOpenMsfLab: () => void;
};

type LabShellProps = {
  sessionId: string;
  onData: (chunk: Uint8Array) => void;
  onExit: (code: number) => void;
  onError: (message: string) => void;
};

function decodeChunks(chunks: Uint8Array[]): string {
  const length = chunks.reduce((total, chunk) => total + chunk.length, 0);
  const bytes = new Uint8Array(length);
  let offset = 0;
  for (const chunk of chunks) {
    bytes.set(chunk, offset);
    offset += chunk.length;
  }
  return new TextDecoder().decode(bytes);
}

function LabShellView({ sessionId, onData, onExit, onError }: LabShellProps) {
  const [container, setContainer] = useState<HTMLDivElement | null>(null);
  useTerminalSession({
    sessionId,
    container,
    active: true,
    onExit,
    onError,
    onReady: () => undefined,
    onData,
  });
  return <div className="terminal-xterm lab-xterm" ref={setContainer} />;
}

const RIGHT_TABS = [
  { id: "briefing", label: "Briefing" },
  { id: "patch", label: "Patch" },
  { id: "detect", label: "Detection" },
  { id: "target", label: "Target build" },
] as const;

type RightTab = (typeof RIGHT_TABS)[number]["id"];
const TIERS = ["T0", "T1", "T2", "T3", "T4"];

function formatTime(value: number): string {
  if (!value) return "—";
  const date = new Date(value);
  return Number.isNaN(date.getTime()) ? "—" : date.toLocaleString();
}

function PlanCard({
  plan,
  busy,
  checked,
  onCheck,
  onPull,
}: {
  plan: LabImagePlan;
  busy: boolean;
  checked: boolean;
  onCheck: (value: boolean) => void;
  onPull: () => void;
}) {
  const digest = plan.digest ?? plan.baseDigest;
  const reference = plan.reference ?? plan.baseReference;
  return (
    <article className="lab-image-card" aria-label={`${variantLabel(plan.variant)} image plan`}>
      <header>
        <div>
          <h3>{plan.variant === "attacker" ? "Attacker image" : variantLabel(plan.variant)}</h3>
          <Badge tone={plan.canStart ? "safe" : plan.reference ? "warn" : "danger"}>{imagePlanStatus(plan)}</Badge>
        </div>
        <code className="lab-image-digest" title={digest ?? undefined}>
          {imageDigestLabel(plan)}
        </code>
      </header>
      <p className="lab-image-ref">{reference ?? "No pinned image for this variant"}</p>
      {digest ? <code className="lab-image-full-digest">{digest}</code> : null}
      <ul className="lab-image-notes">
        {imageReviewChecklist(plan).map((line) => (
          <li key={line}>{line}</li>
        ))}
      </ul>
      {plan.canPull && digest ? (
        <div className="lab-review-row">
          <label>
            <input
              type="checkbox"
              checked={checked}
              onChange={(event) => onCheck(event.target.checked)}
            />
            I reviewed the pinned digest and approve this pull
          </label>
          <button
            type="button"
            className="btn btn-sm btn-primary"
            disabled={!checked || busy}
            onClick={onPull}
          >
            Approve &amp; pull
          </button>
        </div>
      ) : null}
      {plan.variant === "patched" && !plan.reference && !plan.canStart ? (
        <p className="lab-muted">Patched control needs a pinned image or local build; see the patch notes for the rebuild recipe.</p>
      ) : null}
    </article>
  );
}

function ProgressList({ session }: { session: LabSessionView }) {
  return (
    <ul className="lab-progress-list">
      {progressItems(session.progress).map((item) => (
        <li key={item.id} className={item.done ? "lab-progress-item is-done" : "lab-progress-item"}>
          <Icon name={item.done ? "check" : "x"} size={14} />
          <span>{item.label}</span>
        </li>
      ))}
    </ul>
  );
}

export function LabPage({ controller, safetyMode, projectId, projectName, onOpenMsfLab }: LabPageProps) {
  const [track, setTrack] = useState("");
  const [tier, setTier] = useState("");
  const [query, setQuery] = useState("");
  const [rightTab, setRightTab] = useState<RightTab>("briefing");
  const [pullChecks, setPullChecks] = useState<Record<string, boolean>>({});
  const [createId, setCreateId] = useState("");
  const [createTitle, setCreateTitle] = useState("");
  const [createSummary, setCreateSummary] = useState("");
  const [exportVersion, setExportVersion] = useState("1.0.0");
  const [exportAuthor, setExportAuthor] = useState("Local Author");
  const [exportLicense, setExportLicense] = useState("GPL-3.0-or-later");
  const [exportSigned, setExportSigned] = useState(true);
  const [exportResult, setExportResult] = useState<LabPackageExportResult | null>(null);
  const [importPath, setImportPath] = useState("");
  const [importPreview, setImportPreview] = useState<LabPackagePreview | null>(null);
  const [importSelected, setImportSelected] = useState<string[]>([]);
  const [trustUnsigned, setTrustUnsigned] = useState(false);
  const [pinSigner, setPinSigner] = useState(false);
  const [authoringFile, setAuthoringFile] = useState("");
  const [authoringContent, setAuthoringContent] = useState("");
  const transcriptRef = useRef<Uint8Array[]>([]);

  const catalog = controller.catalog;
  const detail = controller.detail;
  const selectedSession =
    controller.sessions.find((session) => session.id === controller.activeSessionId) ?? null;
  const activeSession =
    selectedSession && (!detail || selectedSession.labId === detail.entry.id) ? selectedSession : null;
  const filteredLabs = catalog ? filterLabs(catalog.labs, track, tier, query) : [];
  const tracks = catalog ? trackOptions(catalog.labs) : [];
  const isolation =
    controller.isolation && activeSession && controller.isolation.sessionId === activeSession.id
      ? controller.isolation
      : null;

  function handlePull(plan: LabImagePlan) {
    const digest = plan.digest ?? plan.baseDigest;
    if (!digest || !detail) return;
    const key = `${detail.entry.id}:${plan.variant}`;
    setPullChecks((current) => ({ ...current, [key]: false }));
    void controller.pullImage(detail.entry.id, plan.variant, digest, true);
  }

  async function handleCreateLab() {
    const record = await controller.authorCreate(createId.trim(), createTitle.trim(), createSummary.trim());
    if (record) {
      setCreateId("");
      setCreateTitle("");
      setCreateSummary("");
    }
  }

  async function handleExport() {
    if (!controller.selectedLabId) return;
    const result = await controller.exportPackage(
      controller.selectedLabId,
      exportVersion.trim(),
      exportAuthor.trim(),
      exportLicense.trim(),
      exportSigned,
    );
    if (result) setExportResult(result);
  }

  async function handleInspectPackage() {
    const preview = await controller.previewPackage(importPath.trim());
    setImportPreview(preview);
    setImportSelected(preview ? preview.labs.map((lab) => lab.id) : []);
  }

  async function handleImportPackage() {
    if (!importPreview) return;
    const result = await controller.importPackage(
      importPreview.path,
      importSelected,
      trustUnsigned,
      pinSigner,
    );
    if (result) {
      setImportPreview(null);
      setImportSelected([]);
      setImportPath("");
      setTrustUnsigned(false);
      setPinSigner(false);
    }
  }

  function toggleImportLab(labId: string) {
    setImportSelected((current) =>
      current.includes(labId) ? current.filter((item) => item !== labId) : [...current, labId],
    );
  }

  function openAuthoringFile(name: string, content: string) {
    setAuthoringFile(name);
    setAuthoringContent(content);
  }

  async function saveShellTranscript() {
    if (!activeSession) return;
    const text = decodeChunks(transcriptRef.current);
    transcriptRef.current = [];
    if (text) await controller.saveTranscript(activeSession.id, text);
  }

  async function closeShell() {
    await saveShellTranscript();
    await controller.closeShell();
  }

  const rightContent = detail
    ? rightTab === "briefing"
      ? detail.readme
      : rightTab === "patch"
        ? detail.patch
        : rightTab === "detect"
          ? detail.detect
          : detail.containerfile
    : "";

  return (
    <div className="page lab-page">
      <PageHeader
        eyebrow="Disposable targets"
        title="Lab"
        description="Concept-first labs on isolated rootless Podman networks. Tracks, tiers, recommended paths, code walkthroughs and replayable sessions."
        actions={<Badge tone="lab" icon="flask">M4B</Badge>}
      />

      <div className="lab-banner">
        <Badge tone="lab" icon="flask">LAB</Badge>
        <div>
          <strong>{LAB_LOCAL_NOTE}</strong>
          <p>
            {LAB_SAFETY_NOTE} Current project: {projectName}.
          </p>
        </div>
      </div>

      <div className="lab-safety-note">
        <Icon name={SAFETY_ICONS[safetyMode]} size={16} />
        <span>
          Safety Mode is {SAFETY_LABELS[safetyMode]}. It gates normal-app CVE checks only; the lab keeps
          destructive badges, stop and reset, and Safety Mode never hides, stops, or gates a lab.
        </span>
      </div>

      <Section
        title="Metasploit lab profile"
        description={LAB_MSF_NOTE}
        actions={
          <button type="button" className="btn btn-primary btn-sm" onClick={onOpenMsfLab}>
            <Icon name="terminal" size={14} />
            Open MSF lab profile
          </button>
        }
      >
        <p className="muted-note">
          The MSF lab profile is a separate surface from Safety Mode. Its target guard accepts only the managed
          disposable loopback target; public IPs and host interfaces are refused.
        </p>
      </Section>

      {controller.error ? <ErrorBanner title="Lab" message={controller.error} onDismiss={() => controller.clearMessages()} /> : null}
      {controller.notice ? (
        <div className="notice" role="status">
          <Icon name="info" size={14} />
          <span>{controller.notice}</span>
        </div>
      ) : null}

      <Section
        title="Host and runtime"
        description="Rootless Podman runs the lab plane; the app only orchestrates with argv arrays. Hardware-incompatible labs are hidden."
        actions={
          <div className="lab-header-actions">
            <button type="button" className="btn btn-sm" onClick={() => void controller.refresh(projectId)}>
              <Icon name="refresh" size={14} />
              Refresh
            </button>
            <button type="button" className="btn btn-sm" onClick={() => void controller.cleanupOrphans()} disabled={controller.busy}>
              <Icon name="refresh" size={14} />
              Clean up orphans
            </button>
          </div>
        }
      >
        {controller.loading && !catalog ? (
          <p className="muted-note">Loading lab catalog…</p>
        ) : catalog ? (
          <div className="lab-runtime-grid">
            <div className="lab-runtime-stat">
              <span>Architecture</span>
              <strong>{catalog.host.arch}</strong>
            </div>
            <div className="lab-runtime-stat">
              <span>Podman</span>
              <strong>{catalog.host.podmanVersion ?? "Not installed"}</strong>
              <small>{catalog.host.podmanAvailable ? "rootless runtime ready" : "install Podman 5 or newer"}</small>
            </div>
            <div className="lab-runtime-stat">
              <span>CPU budget</span>
              <strong>{catalog.host.cpuBudget} CPU</strong>
              <small>75% of {catalog.host.cpus} CPU</small>
            </div>
            <div className="lab-runtime-stat">
              <span>Memory budget</span>
              <strong>{catalog.host.memoryBudgetMb} MB</strong>
              <small>75% of {catalog.host.memoryMb} MB</small>
            </div>
            <div className="lab-runtime-stat">
              <span>Catalog</span>
              <strong>{catalog.labs.length} labs</strong>
              <small>independent of Safety Mode</small>
            </div>
          </div>
        ) : (
          <p className="muted-note">Catalog unavailable; try Refresh.</p>
        )}
      </Section>

      <Section
        title="Authoring and .crucible packages"
        description="Create an original draft lab, test it on the internal lab network, export it with fresh checksums and an optional Ed25519 signature, or inspect and install a package. Packages are never uploaded or started automatically."
      >
        <div className="lab-author-grid">
          <article className="lab-author-card">
            <h3>Create authored draft</h3>
            <label htmlFor="lab-create-id">Lab id</label>
            <input
              id="lab-create-id"
              className="input"
              value={createId}
              onChange={(event) => setCreateId(event.target.value)}
              placeholder="my-first-lab"
            />
            <label htmlFor="lab-create-title">Title</label>
            <input
              id="lab-create-title"
              className="input"
              value={createTitle}
              onChange={(event) => setCreateTitle(event.target.value)}
              placeholder="My first lab"
            />
            <label htmlFor="lab-create-summary">Summary</label>
            <input
              id="lab-create-summary"
              className="input"
              value={createSummary}
              onChange={(event) => setCreateSummary(event.target.value)}
              placeholder="What the learner should notice"
            />
            <button
              type="button"
              className="btn btn-primary btn-sm"
              disabled={controller.busy || !createId.trim() || !createTitle.trim() || !createSummary.trim()}
              onClick={() => void handleCreateLab()}
            >
              <Icon name="flask" size={14} />
              Create authored lab
            </button>
            <p className="lab-muted">
              Drafts use the pinned Python base, internal network, target guard and the selected editable files;
              they appear in the catalog with source authored.
            </p>
          </article>

          <article className="lab-author-card">
            <h3>Installed packages</h3>
            {controller.packages.length === 0 ? (
              <p className="lab-muted">No authored or imported packages yet.</p>
            ) : (
              <div className="lab-package-list">
                {controller.packages.map((record) => (
                  <div className="lab-package-row" key={`${record.labId}:${record.version}`}>
                    <div>
                      <strong>{record.title}</strong>
                      <span>
                        {record.labId} · v{record.version} · {record.source} · {record.signatureStatus}
                      </span>
                      <small>{record.author} · {record.license}</small>
                    </div>
                    <div className="lab-package-actions">
                      <button
                        type="button"
                        className="btn btn-sm"
                        onClick={() => void controller.selectLab(record.labId)}
                      >
                        Select
                      </button>
                      <button
                        type="button"
                        className="btn btn-sm"
                        disabled={controller.busy}
                        onClick={() => void controller.removePackage(record.labId, record.version)}
                      >
                        Remove
                      </button>
                    </div>
                  </div>
                ))}
              </div>
            )}
            <h3>Export selected lab</h3>
            <div className="lab-inline-fields">
              <label htmlFor="lab-export-version">Version</label>
              <input
                id="lab-export-version"
                className="input"
                value={exportVersion}
                onChange={(event) => setExportVersion(event.target.value)}
              />
              <label htmlFor="lab-export-author">Author</label>
              <input
                id="lab-export-author"
                className="input"
                value={exportAuthor}
                onChange={(event) => setExportAuthor(event.target.value)}
              />
              <label htmlFor="lab-export-license">License</label>
              <input
                id="lab-export-license"
                className="input"
                value={exportLicense}
                onChange={(event) => setExportLicense(event.target.value)}
              />
            </div>
            <label className="lab-check">
              <input
                type="checkbox"
                checked={exportSigned}
                onChange={(event) => setExportSigned(event.target.checked)}
              />
              Sign checksums with the local Ed25519 author key
            </label>
            <button
              type="button"
              className="btn btn-sm"
              disabled={controller.busy || !controller.selectedLabId}
              onClick={() => void handleExport()}
            >
              <Icon name="hard-drive" size={14} />
              Export .crucible (no upload)
            </button>
            {exportResult ? (
              <p className="lab-muted" role="status">
                Exported {exportResult.path} · SHA-256 {exportResult.sha256.slice(0, 16)}… ·{" "}
                {exportResult.signed ? `signed (${exportResult.signerFingerprint})` : "unsigned"}
              </p>
            ) : null}
          </article>

          <article className="lab-author-card">
            <h3>Import .crucible package</h3>
            <label htmlFor="lab-import-path">Package path (absolute)</label>
            <input
              id="lab-import-path"
              className="input"
              value={importPath}
              onChange={(event) => setImportPath(event.target.value)}
              placeholder="/path/to/my-lab.crucible"
            />
            <button
              type="button"
              className="btn btn-sm"
              disabled={!importPath.trim()}
              onClick={() => void handleInspectPackage()}
            >
              <Icon name="search" size={14} />
              Inspect package
            </button>
            {importPreview ? (
              <div className="lab-import-preview">
                <p>
                  <strong>{importPreview.manifest.title}</strong> · v{importPreview.manifest.version} ·{" "}
                  {importPreview.manifest.author} · {importPreview.manifest.license}
                </p>
                <p>
                  Signature: {importPreview.signatureStatus}
                  {importPreview.signerFingerprint ? ` · key ${importPreview.signerFingerprint}` : ""}
                  {importPreview.signatureStatus === "signed"
                    ? importPreview.keyPinned
                      ? " · key pinned"
                      : " · key not pinned"
                    : ""}
                </p>
                <p className="lab-muted">
                  Minimum app {importPreview.manifest.minAppVersion} · runtime {importPreview.manifest.runtime} ·{" "}
                  {importPreview.files.length} files · SHA-256 {importPreview.sha256.slice(0, 16)}…
                </p>
                <div className="lab-import-labs">
                  {importPreview.labs.map((lab) => (
                    <label key={lab.id} className="lab-check">
                      <input
                        type="checkbox"
                        checked={importSelected.includes(lab.id)}
                        onChange={() => toggleImportLab(lab.id)}
                      />
                      {lab.title} ({lab.id} v{lab.version}) · {lab.track} · {lab.tier} ·{" "}
                      {destructiveLabel(lab.destructive)}
                      {lab.userSuppliedMedia ? " · user-supplied media" : ""}
                    </label>
                  ))}
                </div>
                {importPreview.signatureStatus === "signed" && !importPreview.keyPinned ? (
                  <label className="lab-check">
                    <input
                      type="checkbox"
                      checked={pinSigner}
                      onChange={(event) => setPinSigner(event.target.checked)}
                    />
                    Pin this signer key for {importPreview.manifest.author}
                  </label>
                ) : null}
                {importPreview.signatureStatus === "unsigned" ? (
                  <label className="lab-check">
                    <input
                      type="checkbox"
                      checked={trustUnsigned}
                      onChange={(event) => setTrustUnsigned(event.target.checked)}
                    />
                    Trust this unsigned package once (or enable the global policy in Settings)
                  </label>
                ) : null}
                <button
                  type="button"
                  className="btn btn-primary btn-sm"
                  disabled={controller.busy || importSelected.length === 0}
                  onClick={() => void handleImportPackage()}
                >
                  <Icon name="check" size={14} />
                  Install selected labs (do not start)
                </button>
              </div>
            ) : null}
          </article>
        </div>
      </Section>

      {catalog && catalog.paths.length > 0 ? (
        <Section title="Recommended paths" description="Ordered track paths across the launch catalog.">
          <div className="lab-path-grid">
            {catalog.paths.map((path) => (
              <article className="lab-path-card" key={path.id}>
                <header>
                  <Icon name="flask" size={15} />
                  <h3>{path.name}</h3>
                  <Badge tone="neutral">{path.track}</Badge>
                </header>
                <p>{path.description}</p>
                <div className="lab-path-labs">
                  {path.labs.map((labId, index) => {
                    const lab = catalog.labs.find((entry) => entry.id === labId);
                    if (!lab) return null;
                    return (
                      <button
                        type="button"
                        key={labId}
                        className={`lab-path-chip${controller.selectedLabId === labId ? " is-active" : ""}`}
                        onClick={() => void controller.selectLab(labId)}
                      >
                        <span>{index + 1}</span>
                        {lab.title}
                      </button>
                    );
                  })}
                </div>
              </article>
            ))}
          </div>
        </Section>
      ) : null}

      <Section
        title="Catalog"
        description="Curated labs with their destructive class, target type and runtime state. Runtime-missing labs stay visible with the requirement; hardware-incompatible labs are hidden."
        actions={<Badge tone="lab">{filteredLabs.length} shown</Badge>}
      >
        <div className="lab-catalog-filters">
          <label htmlFor="lab-filter-track">Track</label>
          <select id="lab-filter-track" className="input" value={track} onChange={(event) => setTrack(event.target.value)}>
            <option value="">All tracks</option>
            {tracks.map((name) => (
              <option key={name} value={name}>
                {name}
              </option>
            ))}
          </select>
          <label htmlFor="lab-filter-tier">Tier</label>
          <select id="lab-filter-tier" className="input" value={tier} onChange={(event) => setTier(event.target.value)}>
            <option value="">All tiers</option>
            {TIERS.map((name) => (
              <option key={name} value={name}>
                {name}
              </option>
            ))}
          </select>
          <label htmlFor="lab-filter-query">Search</label>
          <input
            id="lab-filter-query"
            className="input"
            value={query}
            onChange={(event) => setQuery(event.target.value)}
            placeholder="name, CVE, concept"
          />
        </div>
        {filteredLabs.length === 0 ? (
          <EmptyState icon="flask" title="No labs match" description="Adjust the track, tier or search filter." />
        ) : (
          <div className="lab-card-grid">
            {filteredLabs.map((lab) => (
              <button
                type="button"
                key={lab.id}
                aria-label={`lab card ${lab.id}`}
                className={`lab-card${controller.selectedLabId === lab.id ? " is-active" : ""}`}
                onClick={() => void controller.selectLab(lab.id)}
              >
                <header>
                  <div>
                    <span className="lab-card-id">{lab.id}</span>
                    <h3>{lab.title}</h3>
                  </div>
                  {lab.recommended ? <Badge tone="accent">Recommended</Badge> : null}
                </header>
                <p>{lab.summary}</p>
                <div className="lab-card-badges">
                  <Badge tone="neutral">{lab.tier}</Badge>
                  <Badge tone="neutral">{lab.track}</Badge>
                  <Badge tone={destructiveTone(lab.destructive)}>{destructiveLabel(lab.destructive)}</Badge>
                  {lab.cves.map((cve) => (
                    <Badge key={cve} tone={lab.kev ? "danger" : "neutral"}>
                      {cve}
                      {lab.kev ? " · KEV" : ""}
                    </Badge>
                  ))}
                  {lab.source !== "embedded" ? <Badge tone="info">{lab.source}</Badge> : null}
                  {lab.userSuppliedMedia ? <Badge tone="warn">User-supplied media</Badge> : null}
                  {lab.runtimeState !== "ready" ? <Badge tone="warn">{lab.runtimeState}</Badge> : null}
                </div>
                <footer>
                  <span>{lab.difficulty} · {lab.effort} · {lab.timeMinutes} min</span>
                  <span>{lab.targetKind === "build" ? "Podman build" : "Pinned Podman image"}</span>
                </footer>
              </button>
            ))}
          </div>
        )}
      </Section>

      {controller.detailLoading ? (
        <Section title="Lab detail" description="Loading briefing and image plan…">
          <p className="muted-note">Loading…</p>
        </Section>
      ) : detail ? (
        <>
          <Section
            title={detail.entry.title}
            description={detail.entry.summary}
            actions={
              <div className="lab-meta-row">
                <Badge tone="neutral">{detail.entry.tier}</Badge>
                <Badge tone="neutral">{detail.entry.track}</Badge>
                <Badge tone={destructiveTone(detail.entry.destructive)}>{destructiveLabel(detail.entry.destructive)}</Badge>
                <Badge tone="lab">{detail.entry.targetKind === "build" ? "Podman build" : "Pinned image"}</Badge>
              </div>
            }
          >
            <div className="lab-detail-meta">
              <span><strong>id</strong> {detail.entry.id}</span>
              <span><strong>Source</strong> {detail.source}{detail.version ? ` v${detail.version}` : ""}</span>
              {detail.author ? <span><strong>Author</strong> {detail.author}</span> : null}
              {detail.signatureStatus ? <span><strong>Signature</strong> {detail.signatureStatus}</span> : null}
              <span><strong>Concept</strong> {detail.entry.conceptId}</span>
              <span><strong>Difficulty</strong> {detail.entry.difficulty}</span>
              <span><strong>Time</strong> {detail.entry.timeMinutes} min</span>
              <span><strong>Destructive</strong> {destructiveLabel(detail.entry.destructive)}</span>
              {detail.manifest.cves.length > 0 ? <span><strong>CVE</strong> {detail.manifest.cves.join(", ")}</span> : null}
              <span><strong>Blast radius</strong> {detail.manifest.blastRadius}</span>
            </div>
            {detail.entry.destructive !== "none" || detail.entry.warning ? (
              <div className="lab-warning" role="note">
                <Icon name="triangle-alert" size={16} />
                <div>
                  <strong>Destructive lab: {destructiveLabel(detail.entry.destructive)}</strong>
                  <p>{detail.entry.warning ?? "This lab can disrupt or execute inside the disposable target only."}</p>
                </div>
              </div>
            ) : null}
            {detail.userSuppliedMedia ? (
              <div className="lab-warning" role="note">
                <Icon name="triangle-alert" size={16} />
                <div>
                  <strong>User-supplied licensed media</strong>
                  <p>{detail.licenseNotice ?? "Load the pinned image locally from your own licensed media."}</p>
                  <p className="lab-muted">
                    Crucible never pulls or redistributes proprietary images. Place both pinned images in local Podman
                    before starting; no upload happens.
                  </p>
                  {detail.licenseAcknowledged ? (
                    <Badge tone="safe">Licence acknowledged</Badge>
                  ) : (
                    <button
                      type="button"
                      className="btn btn-sm"
                      disabled={controller.busy}
                      onClick={() => void controller.acknowledgeMedia(detail.entry.id)}
                    >
                      <Icon name="check" size={14} />
                      Acknowledge licence and local media
                    </button>
                  )}
                </div>
              </div>
            ) : null}
            <div className="lab-image-grid">
              {(["vulnerable", "patched", "attacker"] as const).map((variant) => {
                const plan = detail.images[variant];
                const key = `${detail.entry.id}:${plan.variant}`;
                return (
                  <PlanCard
                    key={key}
                    plan={plan}
                    busy={controller.busy}
                    checked={Boolean(pullChecks[key])}
                    onCheck={(value) => setPullChecks((current) => ({ ...current, [key]: value }))}
                    onPull={() => handlePull(plan)}
                  />
                );
              })}
            </div>
            <div className="lab-actions">
              <button
                type="button"
                className="btn btn-primary"
                disabled={
                  controller.busy ||
                  !canStartVariant(detail.images.vulnerable, detail.entry.runtimeState) ||
                  (detail.userSuppliedMedia && !detail.licenseAcknowledged)
                }
                onClick={() => void controller.startLab(detail.entry.id, "vulnerable", projectId)}
              >
                <Icon name="flask" size={14} />
                {controller.busy ? "Working…" : "Start vulnerable target"}
              </button>
              <button
                type="button"
                className="btn"
                disabled={
                  controller.busy ||
                  !canStartVariant(detail.images.patched, detail.entry.runtimeState) ||
                  (detail.userSuppliedMedia && !detail.licenseAcknowledged)
                }
                onClick={() => void controller.startLab(detail.entry.id, "patched", projectId)}
              >
                <Icon name="shield" size={14} />
                Start patched control
              </button>
              {!detail.images.patched.canStart && detail.manifest.target.patchedRecipe ? (
                <span className="lab-muted">Patched control recipe: {detail.manifest.target.patchedRecipe}</span>
              ) : null}
            </div>
          </Section>

          {activeSession ? (
            <Section
              title="Workbench"
              description="Disposable target lifecycle, exploit run, isolation check, embedded target shell and progress checklist."
              actions={
                <div className="lab-meta-row">
                  <Badge tone="lab">{activeSession.labId}</Badge>
                  <Badge tone={activeSession.variant === "patched" ? "safe" : "warn"}>{variantLabel(activeSession.variant)}</Badge>
                  <Badge tone={activeSession.status === "running" ? "safe" : activeSession.status === "cleanup_failed" ? "danger" : "neutral"}>
                    {statusLabel(activeSession.status)}
                  </Badge>
                  <Badge tone={activeSession.result === "failed" ? "danger" : activeSession.result === "none" ? "neutral" : "info"}>
                    {resultLabel(activeSession.result)}
                  </Badge>
                </div>
              }
            >
              <div className="lab-workbench-grid">
                <div className="lab-workbench-copy">
                  <div className="lab-detail-meta">
                    <span><strong>Run</strong> {activeSession.runId}</span>
                    <span><strong>Target</strong> {activeSession.targetHost}:{activeSession.targetPort}</span>
                    <span><strong>Lab IP</strong> {activeSession.targetIp} ({activeSession.subnet})</span>
                    <span><strong>Limits</strong> {formatLimits(activeSession.limits)}</span>
                    <span><strong>Network</strong> {activeSession.networkName} (internal)</span>
                    <span><strong>Image</strong> {activeSession.imageRef}</span>
                    {activeSession.replayedFrom ? <span><strong>Replay of</strong> {activeSession.replayedFrom}</span> : null}
                  </div>
                  {activeSession.resultDetail ? <p className="lab-result-detail">{activeSession.resultDetail}</p> : null}
                  <div className="lab-actions">
                    {activeSession.status === "running" ? (
                      <>
                        <button type="button" className="btn btn-primary" disabled={controller.busy} onClick={() => void controller.runExploit(activeSession.id)}>
                          <Icon name="activity" size={14} />
                          Run exploit
                        </button>
                        <button type="button" className="btn" disabled={controller.busy} onClick={() => void controller.probeIsolation(activeSession.id)}>
                          <Icon name="shield" size={14} />
                          Verify isolation
                        </button>
                        <button type="button" className="btn" disabled={controller.busy} onClick={() => void controller.stopLab(activeSession.id)}>
                          <Icon name="x" size={14} />
                          Stop
                        </button>
                        {controller.shellSessionId ? (
                          <button type="button" className="btn" onClick={() => void closeShell()}>
                            <Icon name="x" size={14} />
                            Close target shell
                          </button>
                        ) : (
                          <button type="button" className="btn" disabled={controller.shellOpening} onClick={() => void controller.openShell(activeSession.id)}>
                            <Icon name="terminal" size={14} />
                            {controller.shellOpening ? "Opening shell…" : "Open target shell"}
                          </button>
                        )}
                      </>
                    ) : null}
                    {activeSession.status === "stopped" ? (
                      <button type="button" className="btn btn-primary" disabled={controller.busy} onClick={() => void controller.restartLab(activeSession.id)}>
                        <Icon name="refresh" size={14} />
                        Restart
                      </button>
                    ) : null}
                    {controller.shellSessionId ? (
                      <button type="button" className="btn" onClick={() => void saveShellTranscript()}>
                        <Icon name="hard-drive" size={14} />
                        Save transcript
                      </button>
                    ) : null}
                    {!activeSession.progress.briefing ? (
                      <button type="button" className="btn" onClick={() => void controller.markProgress(activeSession.id, "briefing")}>
                        <Icon name="check" size={14} />
                        Mark briefing read
                      </button>
                    ) : null}
                    <button type="button" className="btn" disabled={controller.busy} onClick={() => void controller.resetLab(activeSession.id)}>
                      <Icon name="refresh" size={14} />
                      Reset
                    </button>
                    <button type="button" className="btn" disabled={controller.busy} onClick={() => void controller.replayLab(activeSession.id)}>
                      <Icon name="arrow-right" size={14} />
                      Replay
                    </button>
                  </div>
                  {controller.shellSessionId ? (
                    <div className="lab-console-frame" aria-label="Target shell terminal">
                      <LabShellView
                        sessionId={controller.shellSessionId}
                        onData={(chunk) => transcriptRef.current.push(chunk)}
                        onExit={() => void closeShell()}
                        onError={() => controller.clearMessages()}
                      />
                    </div>
                  ) : null}
                </div>
                <aside className="lab-workbench-side">
                  <h3>Progress</h3>
                  <ProgressList session={activeSession} />
                  {isolation ? (
                    <div className="lab-isolation">
                      <h3>Isolation report</h3>
                      <div className="lab-isolation-grid">
                        {[
                          ["Gateway blocked", isolation.gatewayBlocked],
                          ["Public egress blocked", isolation.publicBlocked],
                          ["Metadata blocked", isolation.metadataBlocked],
                          ["DNS blocked", isolation.dnsBlocked],
                          ["Capabilities dropped", isolation.capsDropped],
                          ["No host mounts", isolation.noHostMounts],
                          ["No Podman socket", isolation.noPodmanSocket],
                          ["No privileged", isolation.noPrivileged],
                          ["No host network", isolation.noHostNetwork],
                          ["Loopback publish", isolation.loopbackPublished],
                          ["Memory limited", isolation.memoryLimited],
                          ["PIDs limited", isolation.pidsLimited],
                        ].map(([label, ok]) => (
                          <span key={String(label)} className={ok ? "lab-isolation-item is-ok" : "lab-isolation-item is-bad"}>
                            <Icon name={ok ? "check" : "x"} size={13} />
                            {label}
                          </span>
                        ))}
                      </div>
                      <pre className="lab-report-detail">{isolation.detail}</pre>
                    </div>
                  ) : null}
                </aside>
              </div>
              {activeSession.transcript ? (
                <div className="lab-transcript">
                  <h3>Transcript</h3>
                  <pre>{activeSession.transcript}</pre>
                </div>
              ) : null}
            </Section>
          ) : (
            <Section title="Workbench" description="Start a vulnerable target or select a session from the history.">
              <p className="muted-note">No session selected. Start the vulnerable target above, then run the exploit and the patched control.</p>
            </Section>
          )}

          <Section
            title="Code & walkthrough"
            description="Annotated exploit source beside the briefing, patch, detection and target build. The exploit carries the target guard and runs only in the attacker container."
          >
            <div className="lab-code-grid">
              <div className="lab-code-pane">
                <div className="lab-code-head">
                  <h3>Exploit source</h3>
                  <Badge tone="neutral">exploit/exploit.py</Badge>
                </div>
                <pre className="lab-code">{detail.exploit}</pre>
              </div>
              <div className="lab-code-pane">
                <div className="lab-tab-row" role="tablist" aria-label="Lab documentation">
                  {RIGHT_TABS.map((tab) => (
                    <button
                      type="button"
                      key={tab.id}
                      role="tab"
                      aria-selected={rightTab === tab.id}
                      className={`lab-code-tab${rightTab === tab.id ? " is-active" : ""}`}
                      onClick={() => setRightTab(tab.id)}
                    >
                      {tab.label}
                    </button>
                  ))}
                </div>
                <pre className="lab-code">{rightContent}</pre>
              </div>
            </div>
            <p className="muted-note">
              Expected vulnerable marker: <code>{detail.expected.vulnerable.marker}</code>. Patched control requires
              marker absent and target healthy. Reset removes containers, network, volumes and ports.
            </p>
          </Section>

          {detail.editable ? (
            <Section
              title="Edit authored draft"
              description="Files are validated in Rust before writing. Keep the lab id and pinned images, then test vulnerable and patched variants before exporting."
            >
              <div className="lab-editor-files" role="group" aria-label="Authored lab files">
                {detail.files.map((file) => (
                  <button
                    type="button"
                    key={file.name}
                    className={`btn btn-sm${authoringFile === file.name ? " btn-primary" : ""}`}
                    onClick={() => openAuthoringFile(file.name, file.content)}
                  >
                    {file.name}
                  </button>
                ))}
              </div>
              {authoringFile && detail.files.some((file) => file.name === authoringFile) ? (
                <>
                  <label htmlFor="lab-editor-content">Editing {authoringFile}</label>
                  <textarea
                    id="lab-editor-content"
                    className="lab-editor-textarea"
                    value={authoringContent}
                    onChange={(event) => setAuthoringContent(event.target.value)}
                    rows={12}
                  />
                  <button
                    type="button"
                    className="btn btn-primary btn-sm"
                    disabled={controller.busy}
                    onClick={() =>
                      void controller.authorSaveFile(detail.entry.id, authoringFile, authoringContent)
                    }
                  >
                    <Icon name="hard-drive" size={14} />
                    Validate and save file
                  </button>
                </>
              ) : (
                <p className="lab-muted">Choose a file to edit its content.</p>
              )}
            </Section>
          ) : null}

          <Section
            title="Session history"
            description="Completed sessions keep their transcript and code review; replay creates a fresh run id and keeps the old record."
            actions={<Badge tone="neutral">{controller.sessions.length} sessions</Badge>}
          >
            {controller.sessions.length === 0 ? (
              <EmptyState icon="flask" title="No lab sessions yet" description="Start a lab target to create the first session." />
            ) : (
              <div className="lab-session-list">
                {controller.sessions.map((session: LabSessionView) => (
                  <article
                    key={session.id}
                    className={`lab-session-row${session.id === controller.activeSessionId ? " is-active" : ""}`}
                  >
                    <div className="lab-session-meta">
                      <strong>{session.labId}</strong>
                      <Badge tone={session.variant === "patched" ? "safe" : "warn"}>{variantLabel(session.variant)}</Badge>
                      <Badge tone={session.status === "running" ? "safe" : "neutral"}>{statusLabel(session.status)}</Badge>
                      <Badge tone={session.result === "failed" ? "danger" : session.result === "none" ? "neutral" : "info"}>
                        {resultLabel(session.result)}
                      </Badge>
                      <span>{session.runId}</span>
                      <span>127.0.0.1:{session.targetPort}</span>
                      <span>{formatTime(session.createdAt)}</span>
                    </div>
                    <div className="lab-session-actions">
                      <button type="button" className="btn btn-sm" onClick={() => void controller.selectSession(session.id)}>
                        Select
                      </button>
                      <button type="button" className="btn btn-sm" disabled={controller.busy} onClick={() => void controller.replayLab(session.id)}>
                        Replay
                      </button>
                      <button type="button" className="btn btn-sm" disabled={controller.busy} onClick={() => void controller.resetLab(session.id)}>
                        Reset
                      </button>
                    </div>
                  </article>
                ))}
              </div>
            )}
          </Section>
        </>
      ) : (
        <Section title="Lab detail" description="Choose a lab from the catalog or a recommended path.">
          <EmptyState icon="flask" title="No lab selected" description="Select a lab card to view its briefing, targets, code and workbench." />
        </Section>
      )}
    </div>
  );
}
