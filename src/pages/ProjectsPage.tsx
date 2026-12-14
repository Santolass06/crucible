import { useState, type FormEvent } from "react";
import { Badge } from "../components/Badge";
import { EmptyState } from "../components/EmptyState";
import { ErrorBanner } from "../components/ErrorBanner";
import { Icon } from "../components/Icon";
import type { Destination } from "../components/navigation";
import { PageHeader } from "../components/PageHeader";
import { Section } from "../components/Section";
import type { Project } from "../platform/api";

type ProjectsPageProps = {
  projects: Project[];
  activeProjectId: string;
  error: string;
  onCreate: (name: string, scope: string) => void;
  onSelect: (projectId: string) => void;
  onNavigate: (destination: Destination) => void;
};

const CREATED_FORMAT = new Intl.DateTimeFormat(undefined, {
  year: "numeric",
  month: "short",
  day: "numeric",
});

function formatCreated(project: Project): string {
  return project.createdAt > 0 ? CREATED_FORMAT.format(new Date(project.createdAt)) : "Implicit";
}

function validateName(name: string): string {
  if (!name) return "Enter a project name.";
  if (name.length > 80) return "Keep the name to 80 characters or fewer.";
  return "";
}

function validateScope(scope: string): string {
  if (scope.length > 500) return "Keep the scope to 500 characters or fewer.";
  return "";
}

export function ProjectsPage({
  projects,
  activeProjectId,
  error,
  onCreate,
  onSelect,
  onNavigate,
}: ProjectsPageProps) {
  const [name, setName] = useState("");
  const [scope, setScope] = useState("");
  const [nameError, setNameError] = useState("");
  const [scopeError, setScopeError] = useState("");

  function createProject(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    const trimmedName = name.trim();
    const trimmedScope = scope.trim();
    const nextNameError = validateName(trimmedName);
    const nextScopeError = validateScope(trimmedScope);
    setNameError(nextNameError);
    setScopeError(nextScopeError);
    if (nextNameError || nextScopeError) return;
    onCreate(trimmedName, trimmedScope);
    setName("");
    setScope("");
  }

  return (
    <div className="page">
      <PageHeader
        eyebrow="Project context"
        title="Projects"
        description="Scratch is implicit and cannot be deleted. Saved projects group scope, jobs, and history for an engagement."
        actions={
          <button type="button" className="btn" onClick={() => onNavigate("home")}>
            <Icon name="home" size={14} />
            Open Home
          </button>
        }
      />

      {error ? <ErrorBanner title="Project action failed" message={error} /> : null}

      <div className="projects-grid">
        <Section
          title="Projects"
          description="Select the project that new jobs and history belong to."
          actions={<Badge tone="neutral">{projects.length} total</Badge>}
        >
          {projects.length === 0 ? (
            <EmptyState
              icon="folder"
              title="No projects yet"
              description="Scratch stays available for quick runs. Create a project to keep scope and job history together."
              action={
                <button type="button" className="btn btn-sm" onClick={() => onNavigate("home")}>
                  Use Scratch
                </button>
              }
            />
          ) : (
            <div className="table-wrap">
              <table className="data-table">
                <thead>
                  <tr>
                    <th scope="col">Project</th>
                    <th scope="col">Scope</th>
                    <th scope="col">Created</th>
                    <th scope="col">State</th>
                  </tr>
                </thead>
                <tbody>
                  {projects.map((project) => {
                    const isActive = project.id === activeProjectId;
                    const isScratch = project.id === "scratch";
                    return (
                      <tr key={project.id}>
                        <td>
                          <span className="cell-primary">{project.name}</span>
                          {isScratch ? <Badge tone="neutral">Implicit</Badge> : null}
                        </td>
                        <td className="cell-wrap">{project.scope || "No saved scope"}</td>
                        <td className="mono">{formatCreated(project)}</td>
                        <td>
                          {isActive ? (
                            <Badge tone="accent" icon="check">
                              Active
                            </Badge>
                          ) : (
                            <button type="button" className="btn btn-sm" onClick={() => onSelect(project.id)}>
                              <Icon name="arrow-right" size={14} />
                              Select
                            </button>
                          )}
                        </td>
                      </tr>
                    );
                  })}
                </tbody>
              </table>
            </div>
          )}
        </Section>

        <Section
          title="Create project"
          description="Name the engagement and record its authorized scope."
          actions={<Badge tone="info">Local</Badge>}
        >
          <form className="project-form" onSubmit={createProject} noValidate>
            <div className="field">
              <label htmlFor="project-name">Project name</label>
              <input
                id="project-name"
                className="input"
                value={name}
                onChange={(event) => {
                  setName(event.target.value);
                  if (nameError) setNameError("");
                }}
                placeholder="e.g. Home lab retest"
                autoComplete="off"
                aria-invalid={nameError ? true : undefined}
                aria-describedby={nameError ? "project-name-error" : undefined}
              />
              {nameError ? (
                <p className="form-error" id="project-name-error">
                  {nameError}
                </p>
              ) : null}
            </div>

            <div className="field">
              <label htmlFor="project-scope">Scope (optional)</label>
              <input
                id="project-scope"
                className="input"
                value={scope}
                onChange={(event) => {
                  setScope(event.target.value);
                  if (scopeError) setScopeError("");
                }}
                placeholder="e.g. 10.10.10.0/24, owned lab range"
                autoComplete="off"
                aria-invalid={scopeError ? true : undefined}
                aria-describedby={scopeError ? "project-scope-error" : undefined}
              />
              {scopeError ? (
                <p className="form-error" id="project-scope-error">
                  {scopeError}
                </p>
              ) : null}
            </div>

            <div className="field-row">
              <button type="submit" className="btn btn-primary">
                <Icon name="folder-plus" size={14} />
                Create project
              </button>
              <span className="muted-note">Scratch stays available for quick runs.</span>
            </div>
          </form>
          <p className="muted-note project-form-note">
            Projects keep scope and job history together. Scratch keeps quick runs outside a project.
          </p>
        </Section>
      </div>
    </div>
  );
}
