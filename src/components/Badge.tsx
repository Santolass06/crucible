import type { ReactNode } from "react";
import { Icon, type IconName } from "./Icon";

export type Tone = "neutral" | "safe" | "warn" | "danger" | "info" | "lab" | "accent";

type BadgeProps = {
  children: ReactNode;
  tone?: Tone;
  icon?: IconName;
  title?: string;
};

export function Badge({ children, tone = "neutral", icon, title }: BadgeProps) {
  return (
    <span className={`badge badge-${tone}`} title={title}>
      {icon ? <Icon name={icon} size={12} /> : null}
      {children}
    </span>
  );
}
