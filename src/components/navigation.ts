import type { MessageKey } from "../i18n/en";
import type { IconName } from "./Icon";

export type Destination = "home" | "projects" | "lab" | "toolbox" | "settings";

export type DestinationSpec = {
  id: Destination;
  label: string;
  description: string;
  labelKey: MessageKey;
  descriptionKey: MessageKey;
  icon: IconName;
  shortcut: string;
};

export const DESTINATIONS: DestinationSpec[] = [
  {
    id: "home",
    label: "Home",
    labelKey: "nav.home.label",
    descriptionKey: "nav.home.description",
    description: "Status, Doctor, and the next action",
    icon: "home",
    shortcut: "Ctrl+1",
  },
  {
    id: "projects",
    label: "Projects",
    labelKey: "nav.projects.label",
    descriptionKey: "nav.projects.description",
    description: "Scratch and saved engagements",
    icon: "folder",
    shortcut: "Ctrl+2",
  },
  {
    id: "lab",
    label: "Lab",
    labelKey: "nav.lab.label",
    descriptionKey: "nav.lab.description",
    description: "Disposable targets, tracks, and tiers",
    icon: "flask",
    shortcut: "Ctrl+3",
  },
  {
    id: "toolbox",
    label: "Toolbox",
    labelKey: "nav.toolbox.label",
    descriptionKey: "nav.toolbox.description",
    description: "Registered tools and workbench modules",
    icon: "toolbox",
    shortcut: "Ctrl+4",
  },
  {
    id: "settings",
    label: "Settings",
    labelKey: "nav.settings.label",
    descriptionKey: "nav.settings.description",
    description: "Appearance, Safety Mode, evidence, and data",
    icon: "settings",
    shortcut: "Ctrl+5",
  },
];
