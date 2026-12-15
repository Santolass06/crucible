import { describe, expect, it } from "vitest";
import { credentialCountLabel, exportSummary, shortDigest, validateCameradarTarget } from "./model";

describe("cameradar model", () => {
  it("validates one IPv4 address or hostname", () => {
    expect(validateCameradarTarget("127.0.0.1")).toBe("");
    expect(validateCameradarTarget("camera.lab")).toBe("");
    expect(validateCameradarTarget("")).toBe("Enter one IPv4 address or hostname.");
    expect(validateCameradarTarget("127.0.0.1/24")).toContain("IPv4 address or hostname");
    expect(validateCameradarTarget("rtsp://127.0.0.1")).toContain("IPv4 address or hostname");
    expect(validateCameradarTarget("10.0.0.999")).toContain("IPv4 address or hostname");
    expect(validateCameradarTarget("bad host")).toContain("spaces");
    expect(validateCameradarTarget("::1")).toContain("IPv4 address or hostname");
  });

  it("formats counts and export summaries", () => {
    expect(credentialCountLabel({ target: "127.0.0.1", cameras: [], credentials: [] })).toBe(
      "0 cameras · 0 credentials",
    );
    expect(
      credentialCountLabel({
        target: "127.0.0.1",
        cameras: ["rtsp://127.0.0.1:554/a"],
        credentials: [{ camera: null, username: "a", password: "b" }],
      }),
    ).toBe("1 camera · 1 credential");
    expect(
      exportSummary({
        format: "json",
        redacted: true,
        path: "/tmp/report.json",
        content: "{}",
        sha256: "a".repeat(64),
      }),
    ).toBe("JSON · redacted · /tmp/report.json");
    expect(shortDigest("abcdef0123456789")).toBe("abcdef012345…");
    expect(shortDigest("abc")).toBe("abc");
  });
});
