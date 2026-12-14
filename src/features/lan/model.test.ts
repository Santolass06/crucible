import { describe, expect, it } from "vitest";
import type { LanHost } from "../../platform/api";
import {
  formatHostCount,
  hostLabel,
  mergeSourceLabel,
  validateSubnetInput,
} from "./model";

function host(overrides: Partial<LanHost> = {}): LanHost {
  return {
    ip: "192.168.1.10",
    mac: null,
    hostname: null,
    vendor: null,
    sources: [],
    ...overrides,
  };
}

describe("hostLabel", () => {
  it("prefers a trimmed hostname", () => {
    expect(hostLabel(host({ hostname: "  camera.lan  " }))).toBe("camera.lan");
    expect(hostLabel(host({ hostname: "router.lan", ip: "192.168.1.1" }))).toBe("router.lan");
  });

  it("falls back to the IP address when the hostname is absent or blank", () => {
    expect(hostLabel(host({ hostname: null, ip: "192.168.1.42" }))).toBe("192.168.1.42");
    expect(hostLabel(host({ hostname: "   ", ip: "10.0.0.9" }))).toBe("10.0.0.9");
  });

  it("never returns an empty label", () => {
    expect(hostLabel(host({ hostname: null, ip: " " }))).toBe("Unknown host");
  });
});

describe("mergeSourceLabel", () => {
  it("uses the em dash when no source is known", () => {
    expect(mergeSourceLabel([])).toBe("—");
    expect(mergeSourceLabel(["", "   "])).toBe("—");
  });

  it("renders known merge sources with product names", () => {
    expect(mergeSourceLabel(["nmap"])).toBe("Nmap");
    expect(mergeSourceLabel(["arp"])).toBe("ARP");
    expect(mergeSourceLabel(["nmap", "arp"])).toBe("Nmap + ARP");
  });

  it("deduplicates case-insensitively and keeps the first occurrence order", () => {
    expect(mergeSourceLabel(["NMAP", "nmap", " arp "])).toBe("Nmap + ARP");
    expect(mergeSourceLabel(["arp", "nmap", "ARP"])).toBe("ARP + Nmap");
  });

  it("keeps unknown sources as trimmed text", () => {
    expect(mergeSourceLabel(["nmap", "passive-dns"])).toBe("Nmap + passive-dns");
  });
});

describe("formatHostCount", () => {
  it("uses singular and plural labels", () => {
    expect(formatHostCount(0)).toBe("0 hosts");
    expect(formatHostCount(1)).toBe("1 host");
    expect(formatHostCount(2)).toBe("2 hosts");
  });

  it("formats large counts and truncates fractions", () => {
    expect(formatHostCount(1_200)).toBe("1,200 hosts");
    expect(formatHostCount(2.9)).toBe("2 hosts");
  });

  it("normalizes invalid counts to zero", () => {
    expect(formatHostCount(-3)).toBe("0 hosts");
    expect(formatHostCount(Number.NaN)).toBe("0 hosts");
    expect(formatHostCount(Number.POSITIVE_INFINITY)).toBe("0 hosts");
  });
});

describe("validateSubnetInput", () => {
  it.each([
    "192.168.1.0/24",
    "192.168.1.42/24",
    "10.0.0.0/30",
    "10.255.255.255/32",
    "172.16.0.1/32",
    "172.31.255.255/28",
    "192.168.0.0/24",
    "127.0.0.1/32",
    " 192.168.1.0/24 ",
  ])("accepts %s", (input) => {
    expect(validateSubnetInput(input)).toBe("");
  });

  it("requires a subnet instead of an empty value", () => {
    expect(validateSubnetInput("")).toMatch(/enter a private ipv4 subnet/i);
    expect(validateSubnetInput("   ")).toMatch(/enter a private ipv4 subnet/i);
  });

  it("requires one CIDR prefix", () => {
    expect(validateSubnetInput("192.168.1.0")).toMatch(/cidr notation/i);
    expect(validateSubnetInput("192.168.1.0/24/32")).toMatch(/cidr notation/i);
    expect(validateSubnetInput("/24")).toMatch(/cidr notation/i);
  });

  it("rejects whitespace and control characters", () => {
    expect(validateSubnetInput("192.168.1.0 /24")).toMatch(/spaces or control characters/i);
    expect(validateSubnetInput("192.168.1.0/24\u0000")).toMatch(/spaces or control characters/i);
  });

  it("rejects malformed IPv4 addresses", () => {
    expect(validateSubnetInput("192.168.1/24")).toMatch(/valid ipv4/i);
    expect(validateSubnetInput("192.168.1.256/24")).toMatch(/valid ipv4/i);
    expect(validateSubnetInput("192.168.01.0/24")).toMatch(/valid ipv4/i);
    expect(validateSubnetInput("camera.lan/24")).toMatch(/valid ipv4/i);
    expect(validateSubnetInput("fe80::1/64")).toMatch(/valid ipv4/i);
  });

  it("limits the prefix to /24 through /32", () => {
    expect(validateSubnetInput("192.168.1.0/23")).toMatch(/\/24 to \/32/i);
    expect(validateSubnetInput("192.168.1.0/31")).toBe("");
    expect(validateSubnetInput("192.168.1.0/32")).toBe("");
    expect(validateSubnetInput("192.168.1.0/33")).toMatch(/\/24 to \/32/i);
    expect(validateSubnetInput("192.168.1.0/024")).toMatch(/\/24 to \/32/i);
    expect(validateSubnetInput("10.0.0.0/8")).toMatch(/\/24 to \/32/i);
  });

  it("rejects public and non-RFC1918 ranges", () => {
    expect(validateSubnetInput("8.8.8.0/24")).toMatch(/private RFC1918/i);
    expect(validateSubnetInput("172.15.0.0/24")).toMatch(/private RFC1918/i);
    expect(validateSubnetInput("172.32.0.0/24")).toMatch(/private RFC1918/i);
    expect(validateSubnetInput("169.254.1.0/24")).toMatch(/private RFC1918/i);
    expect(validateSubnetInput("0.0.0.0/24")).toMatch(/private RFC1918/i);
  });

  it("allows only 127.0.0.1/32 on loopback", () => {
    expect(validateSubnetInput("127.0.0.2/32")).toMatch(/loopback/i);
    expect(validateSubnetInput("127.0.0.1/24")).toMatch(/loopback/i);
    expect(validateSubnetInput("127.0.0.0/24")).toMatch(/loopback/i);
  });

  it("bounds the input length", () => {
    expect(validateSubnetInput("255.255.255.255/320")).toMatch(/18 characters/i);
  });
});
