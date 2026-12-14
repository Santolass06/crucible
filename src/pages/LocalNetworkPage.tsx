import { useState, type FormEvent } from "react";
import { Badge } from "../components/Badge";
import { EmptyState } from "../components/EmptyState";
import { ErrorBanner } from "../components/ErrorBanner";
import { Icon } from "../components/Icon";
import { PageHeader } from "../components/PageHeader";
import { Section } from "../components/Section";
import { StatusCard } from "../components/StatusCard";
import {
  formatHostCount,
  hostLabel,
  mergeSourceLabel,
  validateSubnetInput,
} from "../features/lan/model";
import type { LanReport } from "../platform/api";
import "./lan-nuclei.css";

type LocalNetworkPageProps = {
  report: LanReport | null;
  scanning: boolean;
  error: string;
  onScan: (subnet: string) => void;
  onBack: () => void;
};

const UNKNOWN = "—";

function displayValue(value: string | null): string {
  const trimmed = value?.trim() ?? "";
  return trimmed || UNKNOWN;
}

export function LocalNetworkPage({
  report,
  scanning,
  error,
  onScan,
  onBack,
}: LocalNetworkPageProps) {
  const [subnet, setSubnet] = useState(() => report?.subnet ?? "");
  const [formError, setFormError] = useState("");

  const hostCount = report?.hosts.length ?? 0;
  const sourceSummary = report
    ? mergeSourceLabel(report.hosts.flatMap((host) => host.sources))
    : UNKNOWN;
  const hostDetail = scanning
    ? "Discovery is running on the entered subnet."
    : "Hosts that answered this discovery sweep";

  function handleSubmit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (scanning) return;
    const cleanSubnet = subnet.trim();
    const nextError = validateSubnetInput(cleanSubnet);
    setFormError(nextError);
    if (nextError) return;
    onScan(cleanSubnet);
  }

  function handleSubnetChange(value: string) {
    setSubnet(value);
    if (formError) setFormError("");
  }

  return (
    <div className="page lan-page">
      <PageHeader
        eyebrow="Network assessment"
        title="Local network"
        description="Discover hosts on one authorized private IPv4 subnet. Private IPv4 only, /24 or narrower; a public range is rejected before any job starts, and no external scans are attempted."
        actions={
          <button type="button" className="btn" onClick={onBack}>
            <Icon name="arrow-right" size={14} className="ln-back-icon" />
            Back
          </button>
        }
      />

      {error ? <ErrorBanner title="Discovery failed" message={error} /> : null}

      <Section
        title="Run discovery"
        description="One host-discovery sweep on the subnet you enter. The backend runs nmap -sn and merges the local ARP table; it never scans outside that scope."
        actions={
          <Badge tone="info" icon="network">
            Nmap + ARP
          </Badge>
        }
      >
        <form className="lan-form" onSubmit={handleSubmit}>
          <div className="lan-form-grid">
            <div className="field">
              <label htmlFor="lan-subnet">Subnet</label>
              <input
                id="lan-subnet"
                className="input"
                value={subnet}
                onChange={(event) => handleSubnetChange(event.target.value)}
                placeholder="192.168.1.0/24"
                autoFocus
                autoComplete="off"
                autoCapitalize="off"
                spellCheck={false}
                required
                aria-invalid={formError ? true : undefined}
                aria-describedby={
                  formError ? "lan-subnet-hint lan-form-error" : "lan-subnet-hint"
                }
              />
              <span className="lan-hint" id="lan-subnet-hint">
                Private IPv4 only: 10/8, 172.16/12, or 192.168/16, with a /24 to /32 prefix.
                127.0.0.1/32 is allowed. No external scans.
              </span>
            </div>

            <div className="lan-form-actions">
              <button
                type="submit"
                className="btn btn-primary"
                disabled={scanning}
                title={scanning ? "A discovery sweep is already running." : undefined}
              >
                <Icon name="search" size={14} />
                {scanning ? "Discovering…" : "Run discovery"}
              </button>
              {scanning ? (
                <span className="lan-scan-status" role="status">
                  <Icon name="activity" size={13} />
                  One sweep in progress
                </span>
              ) : null}
            </div>
          </div>

          {formError ? (
            <p className="form-error" id="lan-form-error" role="alert">
              {formError}
            </p>
          ) : null}

          <p className="muted-note">
            Gateway, network, and broadcast addresses stay in the inventory and are labeled in
            the scan notes. Unknown fields show an em dash.
          </p>
        </form>
      </Section>

      <Section
        title="Host inventory"
        description="Nmap discovery and the local ARP table merged by IP address."
        actions={
          report ? (
            <>
              <Badge tone="info" icon="network">
                {report.subnet || UNKNOWN}
              </Badge>
              <Badge tone="neutral">{formatHostCount(hostCount)}</Badge>
            </>
          ) : (
            <Badge tone="neutral">Not run</Badge>
          )
        }
      >
        {report ? (
          <div className="lan-result" aria-busy={scanning}>
            {scanning ? (
              <p className="lan-scan-status" role="status">
                <Icon name="activity" size={13} />
                Refreshing the host inventory…
              </p>
            ) : null}

            {error ? (
              <p className="lan-stale">Showing the last successful discovery.</p>
            ) : null}

            <div className="lan-summary">
              <StatusCard
                label="Subnet"
                value={<span className="mono">{report.subnet || UNKNOWN}</span>}
                detail="Authorized private IPv4 scope"
                icon="network"
                tone="info"
              />
              <StatusCard
                label="Hosts"
                value={formatHostCount(hostCount)}
                detail={hostDetail}
                icon="hard-drive"
                tone={hostCount > 0 ? "safe" : "neutral"}
              />
              <StatusCard
                label="Evidence"
                value={sourceSummary}
                detail="Nmap discovery merged with the local ARP table"
                icon="activity"
                tone="neutral"
              />
            </div>

            {report.notes.length > 0 ? (
              <div className="lan-notes">
                <h3>Scan notes</h3>
                <ul>
                  {report.notes.map((note, index) => (
                    <li key={`${index}-${note}`}>{note}</li>
                  ))}
                </ul>
              </div>
            ) : null}

            {report.hosts.length > 0 ? (
              <div className="table-wrap">
                <table className="data-table lan-table">
                  <thead>
                    <tr>
                      <th scope="col">IP</th>
                      <th scope="col">MAC</th>
                      <th scope="col">Hostname</th>
                      <th scope="col">Vendor</th>
                      <th scope="col">Sources</th>
                    </tr>
                  </thead>
                  <tbody>
                    {report.hosts.map((host, index) => (
                      <tr key={`${host.ip}-${host.mac ?? "no-mac"}-${index}`}>
                        <td className="mono" title={hostLabel(host)}>
                          {host.ip.trim() || UNKNOWN}
                        </td>
                        <td className="mono">{displayValue(host.mac)}</td>
                        <td>{displayValue(host.hostname)}</td>
                        <td>{displayValue(host.vendor)}</td>
                        <td className="lan-sources">{mergeSourceLabel(host.sources)}</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            ) : (
              <EmptyState
                icon="network"
                title="No hosts discovered"
                description="The sweep returned no hosts on this subnet. Devices that ignore ARP and ICMP can be missed; verify the subnet and that Nmap is installed, then run discovery again."
              />
            )}
          </div>
        ) : scanning ? (
          <div className="lan-waiting" role="status">
            <Icon name="activity" size={18} />
            <div>
              <strong>Discovering hosts…</strong>
              <p>The inventory appears when the sweep finishes. No external scans are attempted.</p>
            </div>
          </div>
        ) : (
          <EmptyState
            icon="network"
            title="No discovery run yet"
            description="Enter a private IPv4 subnet and run discovery. Results include IP, MAC, hostname, vendor, and the sources that reported each host."
          />
        )}
      </Section>
    </div>
  );
}
