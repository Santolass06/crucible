import { useRef, useState } from "react";
import type { Project } from "../platform/api";
import { Badge } from "./Badge";
import { Icon } from "./Icon";
import { Popover } from "./Popover";

type ProjectSwitcherProps = {
  projects: Project[];
  activeProjectId: string;
  onSelect: (projectId: string) => void;
  onManage: () => void;
};

const SCRATCH: Project = {
  id: "scratch",
  name: "Scratch",
  scope: "",
  createdAt: 0,
  updatedAt: 0,
};

function withScratch(projects: Project[]): Project[] {
  return projects.some((project) => project.id === "scratch") ? projects : [SCRATCH, ...projects];
}

function describeScope(project: Project): string {
  const scope = project.scope.trim();
  if (scope.length > 72) return `${scope.slice(0, 71)}…`;
  if (scope) return scope;
  return project.id === "scratch" ? "Implicit project, no saved scope" : "No scope saved";
}

export function ProjectSwitcher({ projects, activeProjectId, onSelect, onManage }: ProjectSwitcherProps) {
  const [open, setOpen] = useState(false);
  const triggerRef = useRef<HTMLButtonElement>(null);
  const options = withScratch(projects);
  const activeProject =
    options.find((project) => project.id === activeProjectId) ??
    options.find((project) => project.id === "scratch") ??
    options[0];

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
        aria-label={`Project: ${activeProject.name}. Switch project.`}
        onClick={() => setOpen((value) => !value)}
      >
        <Icon name="folder" size={14} />
        <span className="project-trigger-name">{activeProject.name}</span>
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
          <p className="menu-label">Projects</p>
          {options.map((project, index) => {
            const isActive = project.id === activeProject.id;
            return (
              <button
                key={project.id}
                type="button"
                role="menuitemradio"
                aria-checked={isActive}
                className={`menu-item${isActive ? " is-current" : ""}`}
                autoFocus={index === 0}
                onClick={() => choose(() => onSelect(project.id))}
              >
                <Icon name="folder" size={16} />
                <span className="menu-item-copy">
                  <strong>{project.name}</strong>
                  <span>{describeScope(project)}</span>
                </span>
                {isActive ? (
                  <Badge tone="accent" icon="check">
                    Active
                  </Badge>
                ) : null}
              </button>
            );
          })}
          <div className="menu-separator" />
          <button type="button" role="menuitem" className="menu-item" onClick={() => choose(onManage)}>
            <Icon name="folder-plus" size={16} />
            <span className="menu-item-copy">
              <strong>Manage projects</strong>
              <span>Create a project or review saved ones</span>
            </span>
            <Icon name="arrow-right" size={14} />
          </button>
          <p className="menu-note">Scratch is always available. Projects group scope, jobs, and history.</p>
        </Popover>
      ) : null}
    </div>
  );
}
