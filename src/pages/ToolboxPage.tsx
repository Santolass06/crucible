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
};

const MODULES: Array<{ name: string; milestone: string; description: string; icon: IconName }> = [
  {
    name: "Nmap",
    milestone: "M1",
    description: "Profiles, target scope, live output, ports, metrics, and XML or text export.",
    icon: "network",
  },
  {
    name: "WiFi",
    milestone: "M3",
    description: "Monitor mode, handshake capture, deauth, and WPS on the external adapter.",
    icon: "wifi",
  },
  {
    name: "BLE",
    milestone: "M5",
    description: "Advertisement scan, GATT explorer, Fast Pair model lookup, and WhisperPair checks.",
    icon: "bluetooth",
  },
  {
    name: "Metasploit",
    milestone: "M4",
    description: "Raw msfconsole, curated presets, module browser, sessions, and user modules.",
    icon: "terminal",
  },
];

export function ToolboxPage({ tools, adapters, refreshing, onRefresh, onNavigate }: ToolboxPageProps) {
  const installed = tools.filter((tool) => tool.installed).length;
  const requiredMissing = tools.filter((tool) => tool.required && !tool.installed).length;
  const external = adapters.filter((adapter) => !adapter.internal).length;
  const toolsTone = requiredMissing > 0 ? "danger" : tools.length > 0 && installed === tools.length ? "safe" : "neutral";

  return (
    <div className="page">
      <PageHeader
        eyebrow="Local toolchain"
        title="Toolbox"
        description="Read-only detection of native Linux tools and adapters. Installation and live runners arrive in later milestones."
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
        description="Planned tool surfaces. These are placeholders, not disabled controls."
        actions={<Badge tone="lab">Roadmap</Badge>}
      >
        <div className="module-grid">
          {MODULES.map((module) => (
            <article className="module-card" key={module.name}>
              <header>
                <Icon name={module.icon} size={18} />
                <h3>{module.name}</h3>
                <Badge tone="neutral">{module.milestone}</Badge>
              </header>
              <p>{module.description}</p>
              <footer>Not in this build</footer>
            </article>
          ))}
        </div>
      </Section>
    </div>
  );
}
