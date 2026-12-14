import { describe, expect, it, vi } from "vitest";
import { searchHitActions } from "./actions";

describe("searchHitActions", () => {
  it("routes each hit kind to its handler", () => {
    const onProject = vi.fn();
    const onTool = vi.fn();
    const onJob = vi.fn();
    const onAudit = vi.fn();
    const actions = searchHitActions(
      [
        { kind: "project", id: "scratch", title: "Scratch", snippet: "", projectId: "scratch", auditId: null },
        { kind: "tool", id: "nmap", title: "nmap", snippet: "7.99", projectId: null, auditId: null },
        { kind: "job", id: "job-1", title: "nmap 127.0.0.1", snippet: "exited", projectId: "scratch", auditId: null },
        { kind: "audit", id: "audit-1", title: "Home audit", snippet: "192.168.1.0/24", projectId: "scratch", auditId: "audit-1" },
        { kind: "device", id: "dev-1", title: "Device 192.168.1.42", snippet: "camera", projectId: "scratch", auditId: "audit-1" },
        { kind: "finding", id: "finding-1", title: "Finding", snippet: "critical", projectId: "scratch", auditId: "audit-2" },
      ],
      { onProject, onTool, onJob, onAudit },
    );

    expect(actions.map((action) => action.id)).toEqual([
      "search-project-scratch",
      "search-tool-nmap",
      "search-job-job-1",
      "search-audit-audit-1",
      "search-device-dev-1",
      "search-finding-finding-1",
    ]);
    expect(actions[2]?.badge?.tone).toBe("info");
    expect(actions[3]?.badge?.tone).toBe("info");
    expect(actions[4]?.badge?.tone).toBe("info");
    expect(actions[5]?.badge?.tone).toBe("info");
    for (const action of actions) action.run();
    expect(onProject).toHaveBeenCalledWith("scratch");
    expect(onTool).toHaveBeenCalledWith("nmap");
    expect(onJob).toHaveBeenCalledWith("job-1");
    expect(onAudit.mock.calls).toEqual([["audit-1"], ["audit-1"], ["audit-2"]]);
  });

  it("falls back to the audit id and ignores hits without an audit", () => {
    const onAudit = vi.fn();
    const actions = searchHitActions(
      [
        { kind: "audit", id: "audit-fallback", title: "Audit", snippet: "", projectId: null, auditId: null },
        { kind: "device", id: "dev-orphan", title: "Device", snippet: "", projectId: null, auditId: null },
      ],
      { onProject: vi.fn(), onTool: vi.fn(), onJob: vi.fn(), onAudit },
    );

    for (const action of actions) action.run();
    expect(onAudit).toHaveBeenCalledTimes(1);
    expect(onAudit).toHaveBeenCalledWith("audit-fallback");
  });
});
