import { describe, expect, it, vi } from "vitest";
import { searchHitActions } from "./actions";

describe("searchHitActions", () => {
  it("routes each hit kind to its handler", () => {
    const onProject = vi.fn();
    const onTool = vi.fn();
    const onJob = vi.fn();
    const actions = searchHitActions(
      [
        { kind: "project", id: "scratch", title: "Scratch", snippet: "", projectId: "scratch" },
        { kind: "tool", id: "nmap", title: "nmap", snippet: "7.99", projectId: null },
        { kind: "job", id: "job-1", title: "nmap 127.0.0.1", snippet: "exited", projectId: "scratch" },
      ],
      { onProject, onTool, onJob },
    );

    expect(actions.map((action) => action.id)).toEqual([
      "search-project-scratch",
      "search-tool-nmap",
      "search-job-job-1",
    ]);
    actions[0]?.run();
    actions[1]?.run();
    actions[2]?.run();
    expect(onProject).toHaveBeenCalledWith("scratch");
    expect(onTool).toHaveBeenCalledWith("nmap");
    expect(onJob).toHaveBeenCalledWith("job-1");
  });
});
