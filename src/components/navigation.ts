import type { IconName } from "./Icon";

export type Destination = "home" | "projects" | "lab" | "toolbox" | "settings";

export type DestinationSpec = {
  id: Destination;
  label: string;
  description: string;
  icon: IconName;
  shortcut: string;
};

export const DESTINATIONS: DestinationSpec[] = [
  {
    id: "home",
    label: "Home",
    description: "Status, Doctor, and the next action",
    icon: "home",
    shortcut: "Ctrl+1",
  },
  {
    id: "projects",
    label: "Projects",
    description: "Scratch and saved engagements",
    icon: "folder",
    shortcut: "Ctrl+2",
  },
  {
    id: "lab",
    label: "Lab",
    description: "Disposable targets, tracks, and tiers",
    icon: "flask",
    shortcut: "Ctrl+3",
  },
  {
    id: "toolbox",
    label: "Toolbox",
    description: "Registered tools and workbench modules",
    icon: "toolbox",
    shortcut: "Ctrl+4",
  },
  {
    id: "settings",
    label: "Settings",
    description: "Appearance, Safety Mode, evidence, and data",
    icon: "settings",
    shortcut: "Ctrl+5",
  },
];
