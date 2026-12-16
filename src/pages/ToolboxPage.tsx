import type { Adapter, ToolReport } from "../platform/api";
import { Badge } from "../components/Badge";
import { Icon, type IconName } from "../components/Icon";
import type { Destination } from "../components/navigation";
import { PageHeader } from "../components/PageHeader";
import { Section } from "../components/Section";
import { ToolTable } from "../components/ToolTable";

type ToolboxPageProps = {
  tools: ToolReport[];
  adapters: Adapter[];
  refreshing: boolean;
  onRefresh: () => void;
  onNavigate: (destination: Destination) => void;
  onOpenModule: (
    module:
      | "terminal"
      | "nmap"
      | "lan"
      | "nuclei"
      | "arsenal"
      | "cve"
      | "audit"
      | "wifi"
      | "hydra"
      | "cameradar"
      | "reports"
      | "msf"
      | "ble"
      | "geomac",
  ) => void;
};

type WorkbenchModule =
  | "terminal"
  | "nmap"
  | "lan"
  | "nuclei"
  | "arsenal"
  | "cve"
  | "audit"
  | "wifi"
  | "hydra"
  | "cameradar"
  | "reports"
  | "msf"
  | "ble"
  | "geomac";

type ModuleCard = {
  name: string;
  milestone: string;
  description: string;
  icon: IconName;
  open: WorkbenchModule | null;
};

const MODULES: ModuleCard[] = [
  {
    name: "Terminal",
    milestone: "M1",
    description: "Local PTY shell with tabs, resize, copy and paste. Closing a tab ends the session; no root shell in M1.",
    icon: "terminal",
    open: "terminal",
  },
  {
    name: "Nmap",
    milestone: "M1",
    description: "Profiles, target scope, live output, ports, metrics, and XML or text export.",
    icon: "network",
    open: "nmap",
  },
  {
    name: "Local Network",
    milestone: "M2",
    description: "Private subnet discovery, ARP merge and a host inventory with evidence.",
    icon: "network",
    open: "lan",
  },
  {
    name: "Nuclei",
    milestone: "M2",
    description: "One authorized target, severity filter, JSONL findings and evidence.",
    icon: "search",
    open: "nuclei",
  },
  {
    name: "Arsenal",
    milestone: "M4A",
    description: "SearchSploit import plus curated argv templates with typed variables, Safety Mode gating, preview, confirmation and run history.",
    icon: "folder",
    open: "arsenal",
  },
  {
    name: "CVE pack",
    milestone: "M2",
    description: "Curated behavioral checks with a product baseline, Safety Mode filter and redacted evidence.",
    icon: "shield",
    open: "cve",
  },
  {
    name: "Home audit",
    milestone: "M2.5",
    description: "Guided inventory of routers, cameras and IoT devices, with CVE matching and remediation. Safe first; intrusive per device.",
    icon: "home",
    open: "audit",
  },
  {
    name: "WiFi",
    milestone: "M3",
    description: "Isolated monitor mode, scan, bounded capture, injection-gated deauth/WPS, MAC restore, handshakes and wordlists on the external adapter.",
    icon: "wifi",
    open: "wifi",
  },
  {
    name: "Hydra",
    milestone: "M4A",
    description: "Validated service, target, credential fields and private wordlists; bounded argv plan, cancel and parsed findings.",
    icon: "key",
    open: "hydra",
  },
  {
    name: "Cameradar",
    milestone: "M4A",
    description: "One-host RTSP camera scan, plain-output parser and private redacted Markdown or JSON export.",
    icon: "search",
    open: "cameradar",
  },
  {
    name: "Reports",
    milestone: "M4A",
    description: "Project Markdown or JSON evidence bundle with SHA-256 manifest, findings and redaction on by default.",
    icon: "hard-drive",
    open: "reports",
  },
  {
    name: "BLE",
    milestone: "M5",
    description: "LE advertisement scan, GATT explorer, Fast Pair model database, WhisperPair verification, simulator and lab chain.",
    icon: "bluetooth",
    open: "ble",
  },
  {
    name: "GeoMac",
    milestone: "M5",
    description: "Offline pin map, pin filters, Apple WLoc lookup, JSON import and masked KML or CSV export.",
    icon: "map",
    open: "geomac",
  },
  {
    name: "Metasploit",
    milestone: "M4",
    description: "Raw msfconsole PTY, curated presets, live module browser, msfvenom payloads, sessions, user modules and the guided lab profile.",
    icon: "terminal",
    open: "msf",
  },
];

export function ToolboxPage({
  tools,
  adapters,
  refreshing,
  onRefresh,
  onNavigate,
  onOpenModule,
}: ToolboxPageProps) {
  const installed = tools.filter((tool) => tool.installed).length;
  const requiredMissing = tools.filter((tool) => tool.required && !tool.installed).length;
  const external = adapters.filter((adapter) => !adapter.internal).length;
  const toolsTone = requiredMissing > 0 ? "danger" : tools.length > 0 && installed === tools.length ? "safe" : "neutral";
  const availableModules = MODULES.filter((module) => module.open !== null).length;

  return (
    <div className="page">
      <PageHeader
        eyebrow="Local toolchain"
        title="Toolbox"
        description="Read-only detection of native Linux tools and adapters. Terminal and Nmap run locally; installation and the remaining runners arrive in later milestones."
        actions={
          <>
            <button type="button" className="btn" onClick={() => onNavigate("home")}>
              <Icon name="activity" size={14} />
              Doctor summary
            </button>
            <button type="button" className="btn btn-primary" onClick={onRefresh} disabled={refreshing}>
              <Icon name="refresh" size={14} />
              {refreshing ? "Detecting…" : "Refresh detection"}
            </button>
          </>
        }
      />

      <Section
        title="Registered tools"
        description="Binaries and versions reported by the local tool registry."
        actions={
          <Badge tone={toolsTone}>
            {installed}/{tools.length} ready
          </Badge>
        }
      >
        <ToolTable tools={tools} emptyLabel="No tools reported. Run the doctor or refresh detection." />
        <p className="muted-note section-note">
          Detection is read-only. No binary is installed, updated, or executed from this page.
        </p>
      </Section>

      <Section
        title="Adapter inventory"
        description="Read-only iw and sysfs inventory. The external adapter is preferred; the internal adapter requires Shared adapter opt-in and a probe."
        actions={
          <Badge tone={external > 0 ? "info" : "warn"}>
            {external > 0 ? `${external} external` : "No external adapter"}
          </Badge>
        }
      >
        {adapters.length === 0 ? (
          <div className="table-empty">
            <Icon name="wifi" size={20} />
            <span>No adapters reported. Connect an external adapter to probe monitor mode.</span>
          </div>
        ) : (
          <div className="table-wrap">
            <table className="data-table">
              <thead>
                <tr>
                  <th scope="col">Interface</th>
                  <th scope="col">Driver</th>
                  <th scope="col">Bus</th>
                  <th scope="col">Role</th>
                  <th scope="col">Modes</th>
                </tr>
              </thead>
              <tbody>
                {adapters.map((adapter) => (
                  <tr key={adapter.name}>
                    <td className="mono">{adapter.name}</td>
                    <td className="mono">{adapter.driver}</td>
                    <td className="mono">{adapter.bus}</td>
                    <td>
                      <Badge tone={adapter.internal ? "neutral" : "info"}>
                        {adapter.internal ? "Internal" : "External"}
                      </Badge>
                    </td>
                    <td className="mono cell-wrap">{adapter.modes.join(" · ")}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
        <p className="muted-note section-note">
          External adapter actions stay hidden until a capability probe proves them. Shared adapter
          mode is an explicit opt-in and restores the primary link.
        </p>
      </Section>

      <Section
        title="Workbench modules"
        description="Terminal, Nmap, WiFi, BLE, GeoMac, Metasploit and the other workbench modules run locally."
        actions={<Badge tone="accent">{availableModules} available</Badge>}
      >
        <div className="module-grid">
          {MODULES.map((module) => {
            const open = module.open;
            return (
              <article className="module-card" key={module.name}>
                <header>
                  <Icon name={module.icon} size={18} />
                  <h3>{module.name}</h3>
                  <Badge tone={open ? "accent" : "neutral"}>{module.milestone}</Badge>
                </header>
                <p>{module.description}</p>
                <footer>
                  {open ? (
                    <button
                      type="button"
                      className="btn btn-sm"
                      aria-label={`Open ${module.name}`}
                      onClick={() => onOpenModule(open)}
                    >
                      Open
                      <Icon name="arrow-right" size={13} />
                    </button>
                  ) : (
                    <span>Roadmap · not in this build</span>
                  )}
                </footer>
              </article>
            );
          })}
        </div>
      </Section>
    </div>
  );
}
