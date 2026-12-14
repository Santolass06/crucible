import type { CommandAction } from "../../components/CommandPalette";
import type { SearchHit } from "../../platform/api";

type SearchHandlers = {
  onProject: (id: string) => void;
  onTool: (id: string) => void;
  onJob: (id: string) => void;
};

export function searchHitActions(hits: SearchHit[], handlers: SearchHandlers): CommandAction[] {
  return hits.map((hit) => {
    const icon = hit.kind === "project" ? "folder" : hit.kind === "tool" ? "toolbox" : "terminal";
    return {
      id: `search-${hit.kind}-${hit.id}`,
      group: "Search results",
      label: hit.title,
      detail: hit.snippet,
      icon,
      badge: {
        text: hit.kind,
        tone: hit.kind === "job" ? "info" : "neutral",
      },
      run: () => {
        if (hit.kind === "project") {
          handlers.onProject(hit.id);
        } else if (hit.kind === "tool") {
          handlers.onTool(hit.id);
        } else {
          handlers.onJob(hit.id);
        }
      },
    };
  });
}
