import { useRef, useState } from "react";
import { Badge } from "./Badge";
import { Icon } from "./Icon";
import { Popover } from "./Popover";

type ProjectSwitcherProps = {
  projectName: string;
  onScratch: () => void;
  onManage: () => void;
};

export function ProjectSwitcher({ projectName, onScratch, onManage }: ProjectSwitcherProps) {
  const [open, setOpen] = useState(false);
  const triggerRef = useRef<HTMLButtonElement>(null);

  function choose(action: () => void) {
    setOpen(false);
    triggerRef.current?.focus();
    action();
  }

  return (
    <div
      className="popover-anchor"
      onKeyDown={(event) => {
        if (event.key === "Escape" && open) {
          event.preventDefault();
          setOpen(false);
          triggerRef.current?.focus();
        }
      }}
    >
      <button
        ref={triggerRef}
        type="button"
        className="project-trigger"
        aria-haspopup="menu"
        aria-expanded={open}
        aria-controls="project-menu"
        aria-label={`Project: ${projectName}. Switch project.`}
        onClick={() => setOpen((value) => !value)}
      >
        <Icon name="folder" size={14} />
        <span className="project-trigger-name">{projectName}</span>
        <Icon name="chevron-down" size={14} />
      </button>
      {open ? (
        <Popover
          id="project-menu"
          label="Switch project"
          role="menu"
          triggerRef={triggerRef}
          onClose={() => setOpen(false)}
          className="project-menu"
        >
          <p className="menu-label">Project</p>
          <button
            type="button"
            role="menuitemradio"
            aria-checked={projectName === "Scratch"}
            className="menu-item is-current"
            autoFocus
            onClick={() => choose(onScratch)}
          >
            <Icon name="folder" size={16} />
            <span className="menu-item-copy">
              <strong>Scratch</strong>
              <span>Implicit project, no saved scope</span>
            </span>
            <Badge tone="accent">Active</Badge>
          </button>
          <div className="menu-separator" />
          <button type="button" role="menuitem" className="menu-item" onClick={() => choose(onManage)}>
            <Icon name="folder-plus" size={16} />
            <span className="menu-item-copy">
              <strong>Manage projects</strong>
              <span>Create a project or review saved ones</span>
            </span>
            <Icon name="arrow-right" size={14} />
          </button>
          <p className="menu-note">Saved projects arrive with the project store in M1.</p>
        </Popover>
      ) : null}
    </div>
  );
}
