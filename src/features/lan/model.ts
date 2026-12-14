import type { LanHost } from "../../platform/api";

const MAX_CIDR_LENGTH = 18;
const PRIVATE_NETWORK_ERROR =
  "Use a private RFC1918 subnet: 10.0.0.0/8, 172.16.0.0/12, or 192.168.0.0/16 with a /24 to /32 prefix.";

const SOURCE_LABELS: Record<string, string> = {
  nmap: "Nmap",
  arp: "ARP",
};

export function hostLabel(host: LanHost): string {
  const hostname = host.hostname?.trim() ?? "";
  if (hostname) return hostname;
  const ip = host.ip.trim();
  return ip || "Unknown host";
}

export function mergeSourceLabel(sources: readonly string[]): string {
  const seen = new Set<string>();
  const labels: string[] = [];

  for (const source of sources) {
    const trimmed = source.trim();
    if (!trimmed) continue;
    const key = trimmed.toLowerCase();
    if (seen.has(key)) continue;
    seen.add(key);
    labels.push(SOURCE_LABELS[key] ?? trimmed);
  }

  return labels.length > 0 ? labels.join(" + ") : "—";
}

export function formatHostCount(count: number): string {
  const normalized = Number.isFinite(count) && count > 0 ? Math.floor(count) : 0;
  return `${normalized.toLocaleString("en-US")} ${normalized === 1 ? "host" : "hosts"}`;
}

function parseOctets(address: string): number[] | null {
  const parts = address.split(".");
  if (parts.length !== 4) return null;

  const octets: number[] = [];
  for (const part of parts) {
    if (!/^(0|[1-9]\d{0,2})$/.test(part)) return null;
    const value = Number(part);
    if (value > 255) return null;
    octets.push(value);
  }
  return octets;
}

function hasControlCharacter(value: string): boolean {
  return Array.from(value).some((character) => {
    const code = character.charCodeAt(0);
    return code < 32 || code === 127;
  });
}

export function validateSubnetInput(input: string): string {
  const value = input.trim();
  if (!value) return "Enter a private IPv4 subnet, for example 192.168.1.0/24.";
  if (value.length > MAX_CIDR_LENGTH) return "Keep the subnet to 18 characters or fewer.";
  if (/\s/.test(value) || hasControlCharacter(value)) {
    return "Subnet cannot contain spaces or control characters.";
  }

  const slash = value.indexOf("/");
  if (slash < 1 || slash !== value.lastIndexOf("/")) {
    return "Use CIDR notation with one prefix, for example 192.168.1.0/24.";
  }

  const address = value.slice(0, slash);
  const prefix = value.slice(slash + 1);
  const octets = parseOctets(address);
  if (!octets) return "Enter a valid IPv4 address such as 192.168.1.0.";
  if (!/^(2[4-9]|3[0-2])$/.test(prefix)) return "Use a prefix from /24 to /32.";

  const [first, second] = octets;
  if (first === 127) {
    return address === "127.0.0.1" && prefix === "32"
      ? ""
      : "Only 127.0.0.1/32 is allowed on loopback.";
  }

  const isPrivate =
    first === 10 ||
    (first === 172 && second >= 16 && second <= 31) ||
    (first === 192 && second === 168);

  return isPrivate ? "" : PRIVATE_NETWORK_ERROR;
}
