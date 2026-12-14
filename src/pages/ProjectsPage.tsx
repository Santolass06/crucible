import { useState, type FormEvent } from "react";
import { Badge } from "../components/Badge";
import { EmptyState } from "../components/EmptyState";
import { Icon } from "../components/Icon";
import type { Destination } from "../components/navigation";
import { PageHeader } from "../components/PageHeader";
import { Section } from "../components/Section";

type ProjectsPageProps = {
  projectName: string;
  onNavigate: (destination: Destination) => void;
};

export function ProjectsPage({ projectName, onNavigate }: ProjectsPageProps) {
  const [name, setName] = useState("");
  const [message, setMessage] = useState("");

  function createProject(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    const value = name.trim();
    if (!value) {
      setMessage("Enter a project name first.");
      return;
    }
    setMessage(`“${value}” was not created. Project persistence arrives with the project store in M1.`);
  }

  return (
    <div className="page">
      <PageHeader
        eyebrow="Project context"
        title="Projects"
        description="The project switcher is always in the top bar. Scratch is implicit, so a quick run needs no setup."
        actions={
          <button type="button" className="btn" onClick={() => onNavigate("home")}>
            <Icon name="home" size={14} />
            Open Home
          </button>
        }
      />

      <div className="projects-grid">
        <article className="project-card is-active">
          <header className="project-card-head">
            <div>
              <p className="project-kicker">Active project</p>
              <h2>{projectName}</h2>
            </div>
            <Badge tone="accent" icon="check">
              Implicit
            </Badge>
          </header>
          <p className="project-description">
            Scratch holds quick runs, history, and evidence without a project wizard. It has no saved
            scope; targets are entered explicitly.
          </p>
          <dl className="project-facts">
            <div>
              <dt>Scope</dt>
              <dd>None saved</dd>
            </div>
            <div>
              <dt>Evidence</dt>
              <dd>Session only</dd>
            </div>
            <div>
              <dt>Targets</dt>
              <dd>Explicit per run</dd>
            </div>
            <div>
              <dt>Lab sessions</dt>
              <dd>Not recorded yet</dd>
            </div>
          </dl>
          <div className="button-row project-actions">
            <button type="button" className="btn btn-sm" onClick={() => onNavigate("home")}>
              <Icon name="arrow-right" size={14} />
              Open Scratch dashboard
            </button>
            <button type="button" className="btn btn-ghost btn-sm" onClick={() => onNavigate("toolbox")}>
              Open Toolbox
            </button>
          </div>
        </article>

        <Section
          title="Create project"
          description="Name, scope, targets, and evidence live together."
          actions={<Badge tone="warn">M1</Badge>}
        >
          <form className="project-form" onSubmit={createProject}>
            <div className="field">
              <label htmlFor="project-name">Project name</label>
              <input
                id="project-name"
                className="input"
                value={name}
                onChange={(event) => setName(event.target.value)}
                placeholder="e.g. Home lab retest"
                autoComplete="off"
              />
            </div>
            <div className="field-row">
              <button type="submit" className="btn btn-primary">
                <Icon name="folder-plus" size={14} />
                Create project
              </button>
              <span className="muted-note">No backend persistence yet.</span>
            </div>
            {message ? (
              <p className="form-note" role="status">
                {message}
              </p>
            ) : null}
          </form>
          <p className="muted-note project-form-note">
            This build keeps Scratch only. The project store, scope editor, and saved history are part
            of M1; nothing is written to disk from this form.
          </p>
        </Section>
      </div>

      <Section title="Saved projects" description="Projects other than Scratch appear here.">
        <EmptyState
          icon="folder"
          title="No saved projects"
          description="Scratch is always available for a quick run. Saved project context arrives with the M1 project store."
          action={
            <button type="button" className="btn btn-sm" onClick={() => onNavigate("home")}>
              Use Scratch
            </button>
          }
        />
      </Section>
    </div>
  );
}
