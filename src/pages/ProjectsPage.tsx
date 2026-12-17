import { useState, type FormEvent } from "react";
import { Badge } from "../components/Badge";
import { EmptyState } from "../components/EmptyState";
import { ErrorBanner } from "../components/ErrorBanner";
import { Icon } from "../components/Icon";
import type { Destination } from "../components/navigation";
import { PageHeader } from "../components/PageHeader";
import { Section } from "../components/Section";
import { useI18n, type Language, type Translate } from "../i18n";
import type { Project } from "../platform/api";

type ProjectsPageProps = {
  projects: Project[];
  activeProjectId: string;
  error: string;
  onCreate: (name: string, scope: string) => void;
  onSelect: (projectId: string) => void;
  onNavigate: (destination: Destination) => void;
};

function formatCreated(project: Project, language: Language, t: Translate): string {
  if (project.createdAt <= 0) return t("projects.format.implicit");
  return new Intl.DateTimeFormat(language === "pt-PT" ? "pt-PT" : "en", {
    year: "numeric",
    month: "short",
    day: "numeric",
  }).format(new Date(project.createdAt));
}

function validateName(name: string, t: Translate): string {
  if (!name) return t("projects.validation.nameRequired");
  if (name.length > 80) return t("projects.validation.nameLong");
  return "";
}

function validateScope(scope: string, t: Translate): string {
  if (scope.length > 500) return t("projects.validation.scopeLong");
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
  const { t, language } = useI18n();
  const [name, setName] = useState("");
  const [scope, setScope] = useState("");
  const [nameError, setNameError] = useState("");
  const [scopeError, setScopeError] = useState("");

  function createProject(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    const trimmedName = name.trim();
    const trimmedScope = scope.trim();
    const nextNameError = validateName(trimmedName, t);
    const nextScopeError = validateScope(trimmedScope, t);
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
        eyebrow={t("projects.eyebrow")}
        title={t("projects.title")}
        description={t("projects.description")}
        actions={
          <button type="button" className="btn" onClick={() => onNavigate("home")}>
            <Icon name="home" size={14} />
            {t("projects.openHome")}
          </button>
        }
      />

      {error ? <ErrorBanner title={t("projects.errorTitle")} message={error} /> : null}

      <div className="projects-grid">
        <Section
          title={t("projects.list.title")}
          description={t("projects.list.description")}
          actions={<Badge tone="neutral">{t("projects.list.total", { count: projects.length })}</Badge>}
        >
          {projects.length === 0 ? (
            <EmptyState
              icon="folder"
              title={t("projects.list.emptyTitle")}
              description={t("projects.list.emptyDescription")}
              action={
                <button type="button" className="btn btn-sm" onClick={() => onNavigate("home")}>
                  {t("projects.list.useScratch")}
                </button>
              }
            />
          ) : (
            <div className="table-wrap">
              <table className="data-table">
                <thead>
                  <tr>
                    <th scope="col">{t("projects.table.project")}</th>
                    <th scope="col">{t("projects.table.scope")}</th>
                    <th scope="col">{t("projects.table.created")}</th>
                    <th scope="col">{t("projects.table.state")}</th>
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
                          {isScratch ? <Badge tone="neutral">{t("projects.table.implicit")}</Badge> : null}
                        </td>
                        <td className="cell-wrap">{project.scope || t("projects.table.noScope")}</td>
                        <td className="mono">{formatCreated(project, language, t)}</td>
                        <td>
                          {isActive ? (
                            <Badge tone="accent" icon="check">
                              {t("projects.table.active")}
                            </Badge>
                          ) : (
                            <button type="button" className="btn btn-sm" onClick={() => onSelect(project.id)}>
                              <Icon name="arrow-right" size={14} />
                              {t("projects.table.select")}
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
          title={t("projects.create.title")}
          description={t("projects.create.description")}
          actions={<Badge tone="info">{t("projects.create.local")}</Badge>}
        >
          <form className="project-form" onSubmit={createProject} noValidate>
            <div className="field">
              <label htmlFor="project-name">{t("projects.create.name")}</label>
              <input
                id="project-name"
                className="input"
                value={name}
                onChange={(event) => {
                  setName(event.target.value);
                  if (nameError) setNameError("");
                }}
                placeholder={t("projects.create.namePlaceholder")}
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
              <label htmlFor="project-scope">{t("projects.create.scope")}</label>
              <input
                id="project-scope"
                className="input"
                value={scope}
                onChange={(event) => {
                  setScope(event.target.value);
                  if (scopeError) setScopeError("");
                }}
                placeholder={t("projects.create.scopePlaceholder")}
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
                {t("projects.create.submit")}
              </button>
              <span className="muted-note">{t("projects.create.scratchNote")}</span>
            </div>
          </form>
          <p className="muted-note project-form-note">{t("projects.create.note")}</p>
        </Section>
      </div>
    </div>
  );
}
