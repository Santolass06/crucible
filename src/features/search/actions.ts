import type { CommandAction } from "../../components/CommandPalette";
import type { IconName } from "../../components/Icon";
import type { SearchHit } from "../../platform/api";

type SearchHandlers = {
  onProject: (id: string) => void;
  onTool: (id: string) => void;
  onJob: (id: string) => void;
  onAudit: (auditId: string) => void;
};

function searchHitIcon(kind: SearchHit["kind"]): IconName {
  if (kind === "project") return "folder";
  if (kind === "tool") return "toolbox";
  if (kind === "job") return "terminal";
  if (kind === "audit") return "home";
  if (kind === "device") return "network";
  return "triangle-alert";
}

export function searchHitActions(hits: SearchHit[], handlers: SearchHandlers): CommandAction[] {
  return hits.map((hit) => {
    const infoTone =
      hit.kind === "job" || hit.kind === "audit" || hit.kind === "device" || hit.kind === "finding";
    return {
      id: `search-${hit.kind}-${hit.id}`,
      group: "Search results",
      label: hit.title,
      detail: hit.snippet,
      icon: searchHitIcon(hit.kind),
      badge: {
        text: hit.kind,
        tone: infoTone ? "info" : "neutral",
      },
      run: () => {
        if (hit.kind === "project") {
          handlers.onProject(hit.id);
        } else if (hit.kind === "tool") {
          handlers.onTool(hit.id);
        } else if (hit.kind === "job") {
          handlers.onJob(hit.id);
        } else {
          const auditId = hit.kind === "audit" ? hit.auditId ?? hit.id : hit.auditId;
          if (auditId) handlers.onAudit(auditId);
        }
      },
    };
  });
}
