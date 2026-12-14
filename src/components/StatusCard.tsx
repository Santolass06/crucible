import type { ReactNode } from "react";
import { Icon, type IconName } from "./Icon";
import type { Tone } from "./Badge";

type StatusCardProps = {
  label: string;
  value: ReactNode;
  detail: string;
  icon: IconName;
  tone?: Tone;
};

export function StatusCard({ label, value, detail, icon, tone = "neutral" }: StatusCardProps) {
  return (
    <article className={`status-card tone-${tone}`}>
      <div className="status-card-label">
        <Icon name={icon} size={14} />
        <span>{label}</span>
      </div>
      <div className="status-card-value">{value}</div>
      <p className="status-card-detail">{detail}</p>
    </article>
  );
}
