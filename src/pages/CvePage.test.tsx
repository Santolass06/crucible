import { fireEvent, render, screen } from "@testing-library/react";
import { describe, expect, it, vi } from "vitest";
import type { CveEntry, CvePackView, CveRunRecord } from "../platform/api";
import { CvePage } from "./CvePage";

const entry: CveEntry = {
  id: "CVE-2017-7921",
  title: "Hikvision camera and NVR authentication bypass",
  severity: "critical",
  cvss: {
    version: "3.1",
    score: 9.8,
    vector: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
    source: "NVD",
  },
  kev: true,
  kevAdded: "2026-03-05",
  published: "2017-05-06",
  module: "camera",
  deviceClass: "camera",
  affected: {
    vendor: "Hikvision",
    product: "Camera firmware",
    versions: "before the vendor fix",
    fixed: "vendor firmware",
  },
  market: {
    wave: "widely-used",
    installedBase: "very-high",
    stillSupported: "false",
    prevalence: "Still common in homes and small offices.",
    prevalenceScore: 5,
    qualityScore: 3,
    rankScore: 13,
  },
  evidence: "behavioral",
  remediation: "Update the firmware and restrict management access.",
  falsePositive: "The baseline must identify the product and the probe must match the XML fields.",
  patchedControl: "The patched fixture keeps the baseline denial and returns 401.",
  references: [{ type: "nvd", url: "https://nvd.nist.gov/vuln/detail/CVE-2017-7921" }],
  variants: [
    {
      id: "device-info-read",
      title: "Read device information through the legacy auth parameter",
      mode: "safe",
      kind: "http-baseline-diff",
      timeoutMs: 5000,
      maxRequests: 2,
      warning: null,
      description: "One baseline and one probe; the body is hashed and discarded.",
      notSent: ["No POST or configuration change"],
      probe: {
        baseline: { method: "GET", path: "/system/deviceInfo", headers: [] },
        baselineExpect: {
          status: [401],
          contentTypeAny: [],
          headersAny: ["app-webs"],
          bodyAll: [],
          bodyAny: [],
          bodyNone: [],
        },
        request: {
          method: "GET",
          path: "/system/deviceInfo?auth=YWRtaW46MTEK",
          headers: [],
        },
        expect: {
          status: [200],
          contentTypeAny: ["xml"],
          headersAny: [],
          bodyAll: ["<deviceinfo>"],
          bodyAny: [],
          bodyNone: [],
        },
        negative: {
          status: [401],
          contentTypeAny: [],
          headersAny: [],
          bodyAll: [],
          bodyAny: [],
          bodyNone: [],
        },
      },
    },
  ],
  fixtures: {
    vulnerable: "fixtures/CVE-2017-7921/vulnerable.json",
    patched: "fixtures/CVE-2017-7921/patched.json",
    ambiguous: "fixtures/CVE-2017-7921/ambiguous.json",
  },
};

const pack: CvePackView = {
  schema: "crucible.cve-pack/v1",
  packVersion: "2026.12.1",
  publishedAt: "2026-12-14",
  sourcesFetchedAt: "2026-12-14",
  license: "GPL-3.0-or-later",
  entriesSha256: "a".repeat(64),
  mode: "safe",
  source: "bundled",
  packSha256: "c".repeat(64),
  signerFingerprint: null,
  installedAt: null,
  entries: [entry],
};

const run: CveRunRecord = {
  id: "cve-fixture-1",
  entryId: entry.id,
  variantId: "device-info-read",
  target: "127.0.0.1:18080",
  mode: "safe",
  variantMode: "safe",
  status: "vulnerable",
  confidence: "confirmed",
  reason: "vulnerable_behavior",
  evidence: {
    baselineStatus: 401,
    probeStatus: 200,
    contentType: "application/xml",
    bodySha256: "b".repeat(64),
    bodyBytes: 198,
    matched: ["status", "bodyAll"],
    failed: [],
    requestsSent: 2,
    durationMs: 2,
  },
  startedAt: 1_765_713_000_000,
  finishedAt: 1_765_713_000_002,
  projectId: "scratch",
};

describe("CvePage", () => {
  it("renders the pack, the stored result and inert references", () => {
    const { container } = render(
      <CvePage
        pack={pack}
        runs={[run]}
        loading={false}
        running={false}
        error=""
        notice=""
        onRefresh={vi.fn()}
        onRun={vi.fn()}
        onBack={vi.fn()}
      />,
    );

    expect(screen.getByRole("heading", { name: "CVE pack" })).toBeInTheDocument();
    expect(screen.getAllByText("Hikvision camera and NVR authentication bypass").length).toBeGreaterThan(0);
    expect(screen.getAllByText("Vulnerable").length).toBeGreaterThan(0);
    expect(screen.getAllByText("Confirmed").length).toBeGreaterThan(0);
    expect(screen.getByText("Variant mode: Safe")).toBeInTheDocument();
    expect(screen.getByText("https://nvd.nist.gov/vuln/detail/CVE-2017-7921")).toBeInTheDocument();
    expect(container.querySelectorAll("a")).toHaveLength(0);
  });

  it("validates the target before calling the runner", () => {
    const onRun = vi.fn();
    render(
      <CvePage
        pack={pack}
        runs={[]}
        loading={false}
        running={false}
        error=""
        notice=""
        onRefresh={vi.fn()}
        onRun={onRun}
        onBack={vi.fn()}
      />,
    );

    fireEvent.click(screen.getByRole("button", { name: "Run check" }));
    expect(onRun).not.toHaveBeenCalled();
    expect(screen.getByRole("alert")).toHaveTextContent("Enter an IPv4 address");

    fireEvent.change(screen.getByLabelText("Target"), {
      target: { value: "192.168.1.10" },
    });
    fireEvent.click(screen.getByRole("button", { name: "Run check" }));
    expect(onRun).toHaveBeenCalledWith("CVE-2017-7921", "device-info-read", "192.168.1.10");
  });
});
