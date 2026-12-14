import type { ToolReport } from "../platform/api";
import { Badge } from "./Badge";
import { Icon } from "./Icon";

type ToolTableProps = {
  tools: ToolReport[];
  emptyLabel: string;
};

export function ToolTable({ tools, emptyLabel }: ToolTableProps) {
  if (tools.length === 0) {
    return (
      <div className="table-empty">
        <Icon name="toolbox" size={20} />
        <span>{emptyLabel}</span>
      </div>
    );
  }

  return (
    <div className="table-wrap">
      <table className="data-table">
        <thead>
          <tr>
            <th scope="col">Tool</th>
            <th scope="col">Binary</th>
            <th scope="col">Version</th>
            <th scope="col">Status</th>
          </tr>
        </thead>
        <tbody>
          {tools.map((tool) => (
            <tr key={tool.id}>
              <td>
                <span className="cell-primary">{tool.id}</span>
                {tool.required ? <Badge tone="neutral">Required</Badge> : null}
              </td>
              <td className="mono">{tool.binary}</td>
              <td className="mono">{tool.version ?? "—"}</td>
              <td>
                <Badge
                  tone={tool.installed ? "safe" : tool.required ? "danger" : "warn"}
                  icon={tool.installed ? "check" : "x"}
                >
                  {tool.installed ? "Ready" : "Missing"}
                </Badge>
              </td>
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );
}
