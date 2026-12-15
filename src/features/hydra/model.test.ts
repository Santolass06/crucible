import { describe, expect, it } from "vitest";
import {
  formatHydraFinding,
  redactHydraArgs,
  serviceById,
  validateHydraPassword,
  validateHydraPort,
  validateHydraTarget,
  validateHydraTasks,
  validateHydraUsername,
} from "./model";

describe("hydra model", () => {
  it("validates targets and ports", () => {
    expect(validateHydraTarget("127.0.0.1")).toBe("");
    expect(validateHydraTarget("camera.lab")).toBe("");
    expect(validateHydraTarget("::1")).toBe("");
    expect(validateHydraTarget("10.0.0.256")).toContain("IPv4 address or hostname");
    expect(validateHydraTarget("127.0.0.1;id")).toContain("IPv4 address or hostname");
    expect(validateHydraTarget("ssh://127.0.0.1")).toContain("IPv4 address or hostname");
    expect(validateHydraTarget("--targets")).toContain("IPv4 address or hostname");
    expect(validateHydraTarget("")).toBe("Enter one host or IP address.");
    expect(validateHydraPort("")).toBe("");
    expect(validateHydraPort("2222")).toBe("");
    expect(validateHydraPort("0")).toContain("1 to 65535");
    expect(validateHydraPort("70000")).toContain("1 to 65535");
  });

  it("validates credentials and task bounds", () => {
    expect(validateHydraUsername("admin")).toBe("");
    expect(validateHydraUsername("")).toBe("Enter a username.");
    expect(validateHydraUsername("bad name")).toContain("without whitespace");
    expect(validateHydraPassword("secret")).toBe("");
    expect(validateHydraPassword("")).toBe("Enter a password.");
    expect(validateHydraPassword("bad\npass")).toContain("printable");
    expect(validateHydraTasks("4")).toBe("");
    expect(validateHydraTasks("0")).toContain("1 to 16");
    expect(validateHydraTasks("17")).toContain("1 to 16");
  });

  it("redacts a single password in displayed args", () => {
    expect(
      redactHydraArgs(["-t", "4", "-f", "-I", "-l", "admin", "-p", "secret", "ssh://127.0.0.1:22"]),
    ).toEqual(["-t", "4", "-f", "-I", "-l", "admin", "-p", "[redacted]", "ssh://127.0.0.1:22"]);
    const wordlist = ["-P", "/tmp/list.txt"];
    expect(redactHydraArgs(wordlist)).toEqual(wordlist);
  });

  it("finds services and formats findings", () => {
    const services = [{ id: "ssh", label: "SSH", defaultPort: 22 }];
    expect(serviceById(services, "ssh")?.defaultPort).toBe(22);
    expect(serviceById(services, "ftp")).toBeUndefined();
    expect(
      formatHydraFinding({ port: 22, service: "ssh", host: "127.0.0.1", login: "admin", password: "x" }),
    ).toBe("ssh://127.0.0.1:22 · admin");
  });
});
