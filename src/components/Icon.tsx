import type { ReactNode } from "react";

export type IconName =
  | "home"
  | "folder"
  | "flask"
  | "toolbox"
  | "settings"
  | "search"
  | "command"
  | "chevron-down"
  | "check"
  | "x"
  | "refresh"
  | "terminal"
  | "wifi"
  | "bluetooth"
  | "radio"
  | "network"
  | "hard-drive"
  | "key"
  | "activity"
  | "circle-check"
  | "triangle-alert"
  | "octagon-alert"
  | "plus"
  | "folder-plus"
  | "moon"
  | "sun"
  | "info"
  | "arrow-right"
  | "shield"
  | "map";

type IconProps = {
  name: IconName;
  size?: number;
  className?: string;
  strokeWidth?: number;
};

const paths: Record<IconName, ReactNode> = {
  home: (
    <>
      <path d="M4 10.5 12 4l8 6.5" />
      <path d="M6 9.5V20h12V9.5" />
      <path d="M10 20v-5h4v5" />
    </>
  ),
  folder: (
    <>
      <path d="M3.5 6.5h6l2 2h9V19a1.5 1.5 0 0 1-1.5 1.5h-14A1.5 1.5 0 0 1 3.5 19z" />
    </>
  ),
  flask: (
    <>
      <path d="M9 3.5h6" />
      <path d="M10 3.5v5l-5.5 9a2 2 0 0 0 1.7 3h11.6a2 2 0 0 0 1.7-3L14 8.5v-5" />
      <path d="M7 15h10" />
    </>
  ),
  toolbox: (
    <>
      <path d="M4 8h16v11H4z" />
      <path d="M9 8V6a2 2 0 0 1 2-2h2a2 2 0 0 1 2 2v2" />
      <path d="M4 12h16" />
      <path d="M10 12v2h4v-2" />
    </>
  ),
  settings: (
    <>
      <path d="M4 7h10" />
      <path d="M18 7h2" />
      <circle cx="16" cy="7" r="2" />
      <path d="M4 17h2" />
      <path d="M10 17h10" />
      <circle cx="8" cy="17" r="2" />
    </>
  ),
  search: (
    <>
      <circle cx="11" cy="11" r="6.5" />
      <path d="m16 16 4 4" />
    </>
  ),
  command: (
    <>
      <path d="M9 6a3 3 0 1 0-3 3h3V6Z" />
      <path d="M15 6a3 3 0 1 1 3 3h-3V6Z" />
      <path d="M9 18a3 3 0 1 1-3-3h3v3Z" />
      <path d="M15 18a3 3 0 1 0 3-3h-3v3Z" />
      <path d="M9 9h6v6H9z" />
    </>
  ),
  "chevron-down": <path d="m6 9 6 6 6-6" />,
  check: <path d="m5 12.5 4.5 4.5L19 7" />,
  x: (
    <>
      <path d="M6 6l12 12" />
      <path d="M18 6 6 18" />
    </>
  ),
  refresh: (
    <>
      <path d="M20 7v5h-5" />
      <path d="M19 12a7 7 0 1 1-2.05-4.95L20 10" />
    </>
  ),
  terminal: (
    <>
      <rect x="3.5" y="4.5" width="17" height="15" rx="2" />
      <path d="m7.5 9 3 3-3 3" />
      <path d="M13 15h4" />
    </>
  ),
  wifi: (
    <>
      <path d="M4 9.5a12 12 0 0 1 16 0" />
      <path d="M7 12.5a8 8 0 0 1 10 0" />
      <path d="M10 15.5a4 4 0 0 1 4 0" />
      <circle cx="12" cy="19" r="0.7" fill="currentColor" stroke="none" />
    </>
  ),
  bluetooth: <path d="m7 7 10 10-5 4V3l5 4L7 17" />,
  radio: (
    <>
      <circle cx="12" cy="12" r="2" />
      <path d="M7.8 7.8a6 6 0 0 0 0 8.4" />
      <path d="M16.2 16.2a6 6 0 0 0 0-8.4" />
      <path d="M5 5a10 10 0 0 0 0 14" />
      <path d="M19 19a10 10 0 0 0 0-14" />
    </>
  ),
  network: (
    <>
      <circle cx="12" cy="5" r="2.2" />
      <circle cx="5" cy="18" r="2.2" />
      <circle cx="19" cy="18" r="2.2" />
      <path d="M12 7.2v4.3" />
      <path d="m10.5 10.5-4 5.5" />
      <path d="m13.5 10.5 4 5.5" />
    </>
  ),
  "hard-drive": (
    <>
      <rect x="3.5" y="5.5" width="17" height="13" rx="2" />
      <path d="M3.5 13h17" />
      <circle cx="7" cy="16" r="0.7" fill="currentColor" stroke="none" />
      <path d="M12 16h5" />
    </>
  ),
  key: (
    <>
      <circle cx="8" cy="15" r="4" />
      <path d="m11 12 8-8" />
      <path d="m16 4 4 4" />
      <path d="m14 6 2 2" />
    </>
  ),
  activity: <path d="M3 12h4l2.5-6 5 12 2.5-6h4" />,
  "circle-check": (
    <>
      <circle cx="12" cy="12" r="8.5" />
      <path d="m8.5 12.5 2.5 2.5 4.8-5.5" />
    </>
  ),
  "triangle-alert": (
    <>
      <path d="M12 4 21 19H3z" />
      <path d="M12 9v4.5" />
      <circle cx="12" cy="16.6" r="0.7" fill="currentColor" stroke="none" />
    </>
  ),
  "octagon-alert": (
    <>
      <path d="M8 3.5h8L20.5 8v8L16 20.5H8L3.5 16V8z" />
      <path d="M12 8v5" />
      <circle cx="12" cy="16.2" r="0.7" fill="currentColor" stroke="none" />
    </>
  ),
  plus: (
    <>
      <path d="M12 5v14" />
      <path d="M5 12h14" />
    </>
  ),
  "folder-plus": (
    <>
      <path d="M3.5 6.5h6l2 2h9V19a1.5 1.5 0 0 1-1.5 1.5h-14A1.5 1.5 0 0 1 3.5 19z" />
      <path d="M12 11v6" />
      <path d="M9 14h6" />
    </>
  ),
  moon: <path d="M20 14.5A8.5 8.5 0 0 1 9.5 4 8.5 8.5 0 1 0 20 14.5Z" />,
  sun: (
    <>
      <circle cx="12" cy="12" r="4" />
      <path d="M12 2.5v2M12 19.5v2M2.5 12h2M19.5 12h2M5.3 5.3l1.4 1.4M17.3 17.3l1.4 1.4M18.7 5.3l-1.4 1.4M6.7 17.3l-1.4 1.4" />
    </>
  ),
  info: (
    <>
      <circle cx="12" cy="12" r="8.5" />
      <path d="M12 11v5" />
      <circle cx="12" cy="8" r="0.7" fill="currentColor" stroke="none" />
    </>
  ),
  shield: (
    <>
      <path d="M12 3.5 19 6v5c0 4.5-3 7.5-7 9.5-4-2-7-5-7-9.5V6z" />
      <path d="m9 12 2 2 4-4" />
    </>
  ),
  "arrow-right": (
    <>
      <path d="M4 12h16" />
      <path d="m14 6 6 6-6 6" />
    </>
  ),
  map: (
    <>
      <path d="M3.5 6.5 9 4l6 2.5L20.5 4v13.5L15 20l-6-2.5L3.5 20z" />
      <path d="M9 4v13.5" />
      <path d="M15 6.5V20" />
    </>
  ),
};

export function Icon({ name, size = 16, className, strokeWidth = 1.5 }: IconProps) {
  return (
    <svg
      aria-hidden="true"
      focusable="false"
      className={className}
      width={size}
      height={size}
      viewBox="0 0 24 24"
      fill="none"
      stroke="currentColor"
      strokeWidth={strokeWidth}
      strokeLinecap="round"
      strokeLinejoin="round"
    >
      {paths[name]}
    </svg>
  );
}
