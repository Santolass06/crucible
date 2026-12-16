import type { SafetyMode } from "../features/safety/model";
import { Badge } from "../components/Badge";
import { Icon } from "../components/Icon";
import { PageHeader } from "../components/PageHeader";
import { SAFETY_ICONS, SAFETY_LABELS } from "../components/safety";
import { Section } from "../components/Section";

type LabPageProps = {
  safetyMode: SafetyMode;
  onOpenMsfLab: () => void;
};

const TIERS = [
  { id: "T0", name: "Foundations", detail: "First lab, no CVE · 20–40 min" },
  { id: "T1", name: "Classic", detail: "Beginner, known bug class · 30–60 min" },
  { id: "T2", name: "Current", detail: "Intermediate, 2024–2026 products · 45–90 min" },
  { id: "T3", name: "Advanced", detail: "Multi-step, chained, VM or AD · 1–3 h" },
  { id: "T4", name: "Research", detail: "CTF-like, custom exploit work · 3 h+" },
];

const TRACKS = [
  {
    name: "Web & API",
    tiers: ["T0", "T1", "T2"],
    concepts: "XSS · CSRF · SQLi · SSRF · auth / IDOR · deserialization",
  },
  {
    name: "Network & Infrastructure",
    tiers: ["T0", "T1", "T2"],
    concepts: "SMB / RDP · Kerberos · NTLM relay · DNS · pivoting",
  },
  {
    name: "Memory & Binary",
    tiers: ["T0", "T1", "T2"],
    concepts: "Stack overflow · format string · UAF · ROP · mitigations",
  },
  {
    name: "Crypto & Identity",
    tiers: ["T1", "T2"],
    concepts: "TLS · padding oracle · JWT · weak randomness · PKI",
  },
  {
    name: "Wireless & Hardware",
    tiers: ["T1", "T2"],
    concepts: "WPA / WPS · KRACK · Fast Pair · GATT · hardware interfaces",
  },
];

const PILOTS = [
  { name: "Reflected XSS", track: "Web & API", tier: "T1", concept: "Output encoding" },
  { name: "SQL injection", track: "Web & API", tier: "T1", concept: "Query handling" },
  { name: "Stack overflow", track: "Memory & Binary", tier: "T2", concept: "Memory safety" },
];

export function LabPage({ safetyMode, onOpenMsfLab }: LabPageProps) {
  return (
    <div className="page">
      <PageHeader
        eyebrow="Disposable targets"
        title="Lab"
        description="Concept-first labs on an isolated local network. The lab is a separate surface: Safety Mode never hides it, stops it, or gates its targets."
        actions={<Badge tone="lab" icon="flask">M4B</Badge>}
      />

      <div className="lab-banner">
        <Badge tone="lab" icon="flask">M4B</Badge>
        <div>
          <strong>Container lab runner preview. The full lab runner arrives in M4B.</strong>
          <p>
            Tracks, tiers, and pilots below are catalog preview only. The Metasploit lab profile above is
            available now with guided exercises and a disposable loopback target.
          </p>
        </div>
      </div>

      <div className="lab-safety-note">
        <Icon name={SAFETY_ICONS[safetyMode]} size={16} />
        <span>
          Safety Mode is {SAFETY_LABELS[safetyMode]}. It gates normal-app CVE checks only; labs keep
          their own destructive badges, stop, and reset.
        </span>
      </div>

      <Section
        title="Metasploit lab profile"
        description="Guided exercises against a disposable loopback target with a raw console, walkthrough, reset and replay. A separate surface from Safety Mode."
        actions={
          <button type="button" className="btn btn-primary btn-sm" onClick={onOpenMsfLab}>
            <Icon name="terminal" size={14} />
            Open MSF lab profile
          </button>
        }
      >
        <p className="muted-note">
          Safety Mode never hides, stops, or gates the lab or msfconsole. The MSF lab target guard accepts only the
          managed disposable target; public IPs and host interfaces are refused.
        </p>
      </Section>

      <Section title="Tracks" description="Five tracks visible at launch, each with concept labs and CVE variants.">
        <div className="track-grid">
          {TRACKS.map((track) => (
            <article className="track-card" key={track.name}>
              <header>
                <Icon name="flask" size={16} />
                <h3>{track.name}</h3>
              </header>
              <div className="chip-row">
                {track.tiers.map((tier) => (
                  <Badge key={tier} tone="neutral">
                    {tier}
                  </Badge>
                ))}
              </div>
              <p>{track.concepts}</p>
              <footer>Catalog entries appear when the runner can prove them.</footer>
            </article>
          ))}
        </div>
      </Section>

      <div className="lab-grid">
        <Section title="Tiers" description="How a lab is scoped and how long it takes.">
          <ul className="tier-list">
            {TIERS.map((tier) => (
              <li key={tier.id}>
                <Badge tone="neutral">{tier.id}</Badge>
                <div>
                  <strong>{tier.name}</strong>
                  <span>{tier.detail}</span>
                </div>
              </li>
            ))}
          </ul>
        </Section>

        <Section title="Pilots" description="The first three labs to author before the rest of the catalog.">
          <div className="pilot-list">
            {PILOTS.map((pilot) => (
              <article className="pilot-row" key={pilot.name}>
                <div className="pilot-copy">
                  <strong>{pilot.name}</strong>
                  <span>
                    {pilot.track} · {pilot.concept}
                  </span>
                </div>
                <Badge tone="neutral">{pilot.tier}</Badge>
                <Badge tone="lab">Catalog only</Badge>
              </article>
            ))}
          </div>
          <p className="muted-note">
            Missing runtime requirements and hardware-incompatible entries are hidden by the catalog
            gate, not shown as broken buttons.
          </p>
        </Section>
      </div>
    </div>
  );
}
