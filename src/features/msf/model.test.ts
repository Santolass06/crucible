import { describe, expect, it } from "vitest";
import type { MsfModule, MsfPreset, MsfvenomPlan } from "../../platform/api";
import {
  filterModules,
  formatMsfvenomCommand,
  MSF_LAB_GUARD_MESSAGE,
  presetText,
  sessionInteractCommand,
  validateLhost,
  validateLport,
  validateMsfLabTargetHost,
  validateMsfLabTargetPort,
} from "./model";

const modules: MsfModule[] = [
  {
    path: "exploit/windows/smb/ms17_010_eternalblue",
    disclosure: "2017-03-14",
    rank: "average",
    name: "MS17-010 EternalBlue",
  },
  {
    path: "auxiliary/scanner/http/http_version",
    disclosure: "",
    rank: "normal",
    name: "HTTP Version Detection",
  },
];

const preset: MsfPreset = {
  id: "service-recon",
  name: "Service recon",
  category: "Scanner",
  description: "Recon",
  commands: ["search auxiliary/scanner", "use auxiliary/scanner/http/http_version"],
  references: ["https://docs.metasploit.com/"],
};

const plan: MsfvenomPlan = {
  payload: "linux/x64/meterpreter/reverse_tcp",
  format: "elf",
  lhost: "127.0.0.1",
  lport: 4444,
  args: [
    "-p",
    "linux/x64/meterpreter/reverse_tcp",
    "LHOST=127.0.0.1",
    "LPORT=4444",
    "-f",
    "elf",
    "-o",
    "/tmp/crucible-payloads/a b.elf",
  ],
  outputPath: "/tmp/crucible-payloads/a b.elf",
  timeoutMs: 180000,
};

describe("msf model", () => {
  it("filters modules by path, rank and description", () => {
    expect(filterModules(modules, "")).toHaveLength(2);
    expect(filterModules(modules, "http").map((module) => module.rank)).toEqual(["normal"]);
    expect(filterModules(modules, "2017").map((module) => module.path)).toEqual([
      "exploit/windows/smb/ms17_010_eternalblue",
    ]);
    expect(filterModules(modules, "nothing")).toEqual([]);
  });

  it("builds inert preset text and console interaction commands", () => {
    expect(presetText(preset)).toBe("search auxiliary/scanner\nuse auxiliary/scanner/http/http_version");
    expect(sessionInteractCommand(7)).toBe("sessions -i 7");
  });

  it("validates the lab target guard and msfvenom fields", () => {
    expect(validateMsfLabTargetHost("127.0.0.1")).toBe("");
    for (const host of ["8.8.8.8", "192.168.1.1", "wlo1", "localhost", " 127.0.0.1", "127.0.0.1 "]) {
      expect(validateMsfLabTargetHost(host)).toBe(MSF_LAB_GUARD_MESSAGE);
    }
    expect(validateMsfLabTargetPort("")).toBe("");
    expect(validateMsfLabTargetPort("4444")).toBe("");
    expect(validateMsfLabTargetPort("0")).not.toBe("");
    expect(validateMsfLabTargetPort("70000")).not.toBe("");
    expect(validateMsfLabTargetPort("abc")).not.toBe("");
    expect(validateLhost("127.0.0.1", true)).toBe("");
    expect(validateLhost("", true)).not.toBe("");
    expect(validateLhost("127.0.0.1=bad", true)).not.toBe("");
    expect(validateLhost("", false)).toBe("");
    expect(validateLhost("127.0.0.1", false)).not.toBe("");
    expect(validateLport("4444")).toBe("");
    expect(validateLport("0")).not.toBe("");
    expect(validateLport("65536")).not.toBe("");
  });

  it("formats a shell-free msfvenom preview", () => {
    const preview = formatMsfvenomCommand(plan);
    expect(preview).toContain('LHOST=127.0.0.1');
    expect(preview).toContain('"/tmp/crucible-payloads/a b.elf"');
  });
});
