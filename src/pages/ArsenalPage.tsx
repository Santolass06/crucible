import { useState, type FormEvent } from "react";
import { Badge } from "../components/Badge";
import { EmptyState } from "../components/EmptyState";
import { ErrorBanner } from "../components/ErrorBanner";
import { Icon } from "../components/Icon";
import { PageHeader } from "../components/PageHeader";
import { Section } from "../components/Section";
import {
  MAX_QUERY_LENGTH,
  formatArsenalCommand,
  formatCve,
  formatImportedAt,
  isImported,
  riskLabel,
  shortPath,
  validateQuery,
  validateTemplateInputs,
  visibleTemplates,
} from "../features/arsenal/model";
import type { ArsenalTemplatesController } from "../features/arsenal/useArsenalTemplates";
import type { SafetyMode } from "../features/safety/model";
import type {
  ArsenalEntry,
  ArsenalPlan,
  ArsenalTemplate,
  ExploitSearchHit,
} from "../platform/api";
import "./arsenal.css";
import "./tools.css";

type ArsenalPageProps = {
  results: ExploitSearchHit[];
  entries: ArsenalEntry[];
  searching: boolean;
  error: string;
  notice: string;
  safetyMode: SafetyMode;
  projectId: string;
  templates: ArsenalTemplatesController;
  onSearch: (query: string) => void;
  onImport: (hit: ExploitSearchHit) => void;
  onBack: () => void;
};

function importedIso(importedAt: number): string | undefined {
  if (!Number.isFinite(importedAt) || importedAt <= 0) return undefined;
  const date = new Date(importedAt);
  return Number.isNaN(date.getTime()) ? undefined : date.toISOString();
}

const VARIABLE_PLACEHOLDERS: Record<string, string> = {
  IP: "192.168.1.10",
  PORT: "443",
  MAC: "aa:bb:cc:dd:ee:ff",
  GW: "192.168.1.1",
  MASK: "24",
  USER: "admin",
};

function TemplateRunnerCard({
  template,
  controller,
  projectId,
}: {
  template: ArsenalTemplate;
  controller: ArsenalTemplatesController;
  projectId: string;
}) {
  const [values, setValues] = useState<Record<string, string>>(() =>
    Object.fromEntries(template.variables.map((variable) => [variable, ""])),
  );
  const [errors, setErrors] = useState<Record<string, string>>({});
  const [plan, setPlan] = useState<ArsenalPlan | null>(null);
  const [confirmed, setConfirmed] = useState(false);

  function resetPlan() {
    setPlan(null);
    setConfirmed(false);
  }

  function updateValue(variable: string, value: string) {
    setValues((current) => ({ ...current, [variable]: value }));
    setErrors((current) => {
      if (!current[variable]) return current;
      const next = { ...current };
      delete next[variable];
      return next;
    });
    resetPlan();
  }

  async function handlePreview() {
    resetPlan();
    const nextErrors = validateTemplateInputs(template, values);
    setErrors(nextErrors);
    if (Object.keys(nextErrors).length > 0) return;
    const result = await controller.plan(template.id, values);
    if (result) setPlan(result);
  }

  async function handleRun() {
    if (!plan || !confirmed) return;
    const result = await controller.run(template.id, values, true, projectId);
    if (result) setConfirmed(false);
  }

  return (
    <article className="tool-card" aria-label={`${template.name} template`}>
      <header className="tool-card-head">
        <div>
          <h3>{template.name}</h3>
          <p>{template.description}</p>
        </div>
        <div className="tool-badge-row">
          <Badge tone={template.mode === "safe" ? "safe" : template.mode === "intrusive" ? "lab" : "danger"}>
            {template.mode}
          </Badge>
          <Badge tone="neutral">{riskLabel(template.risk)}</Badge>
          <Badge tone="info" icon="terminal">
            {template.command}
          </Badge>
        </div>
      </header>
      <p className="muted-note">
        {template.id} · {template.timeoutMs} ms timeout · references:{" "}
        {template.references.join(", ")}
      </p>
      {template.warning ? <p className="tool-warning">{template.warning}</p> : null}
      <div className="tool-variable-grid">
        {template.variables.map((variable) => (
          <div className="field" key={variable}>
            <label htmlFor={`${template.id}-${variable}`}>{`{${variable}}`}</label>
            <input
              id={`${template.id}-${variable}`}
              className="input mono"
              value={values[variable] ?? ""}
              onChange={(event) => updateValue(variable, event.target.value)}
              placeholder={VARIABLE_PLACEHOLDERS[variable] ?? ""}
              autoComplete="off"
              autoCapitalize="off"
              spellCheck={false}
              aria-invalid={errors[variable] ? true : undefined}
              aria-describedby={errors[variable] ? `${template.id}-${variable}-error` : undefined}
            />
            {errors[variable] ? (
              <p className="form-error" id={`${template.id}-${variable}-error`} role="alert">
                {errors[variable]}
              </p>
            ) : null}
          </div>
        ))}
      </div>
      <p className="muted-note">
        Arguments are substituted as a single argv element, never through a shell. The template is
        validated against the global Safety Mode again when it starts.
      </p>
      <div className="tool-actions">
        <button
          type="button"
          className="btn"
          onClick={() => {
            void handlePreview();
          }}
          disabled={controller.loading}
        >
          <Icon name="search" size={14} />
          Preview plan
        </button>
        <button
          type="button"
          className="btn btn-primary"
          onClick={() => {
            void handleRun();
          }}
          disabled={!plan || !confirmed || controller.busy}
        >
          <Icon name="terminal" size={14} />
          {controller.busy ? "Starting…" : "Confirm and run"}
        </button>
      </div>
      {plan ? (
        <div className="tool-plan" role="status">
          <div className="tool-plan-head">
            <Badge tone="safe" icon="check">
              Plan resolved
            </Badge>
            <span className="muted-note">No command has run yet.</span>
          </div>
          <code className="mono tool-command">{formatArsenalCommand(plan)}</code>
          {plan.warning ? <p className="tool-warning">{plan.warning}</p> : null}
          <label className="tool-check">
            <input
              type="checkbox"
              checked={confirmed}
              onChange={(event) => setConfirmed(event.target.checked)}
            />
            <span>I reviewed the resolved command and target.</span>
          </label>
        </div>
      ) : null}
    </article>
  );
}

export function ArsenalPage({
  results,
  entries,
  searching,
  error,
  notice,
  safetyMode,
  projectId,
  templates,
  onSearch,
  onImport,
  onBack,
}: ArsenalPageProps) {
  const allowedTemplates = visibleTemplates(templates.templates, safetyMode);
  const [query, setQuery] = useState("");
  const [formError, setFormError] = useState("");
  const [hasSearched, setHasSearched] = useState(false);

  function handleSearch(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (searching) return;
    const nextError = validateQuery(query);
    if (nextError) {
      setFormError(nextError);
      return;
    }
    setFormError("");
    setHasSearched(true);
    onSearch(query.trim());
  }

  const emptyTitle = searching
    ? "Searching SearchSploit…"
    : error
      ? "Search did not complete"
      : hasSearched
        ? "No matches"
        : "No search yet";
  const emptyDescription = searching
    ? "The local read-only database is being queried. Results appear when the search finishes."
    : error
      ? "Resolve the search error above, then run the query again."
      : hasSearched
        ? "No local exploit entry matches this query. Try a product, a version, a title, or a CVE identifier."
        : "Search the local SearchSploit database by product, version, title, or CVE. Queries stay on this machine.";

  return (
    <div className="page arsenal-page">
      <PageHeader
        eyebrow="Exploit reference"
        title="Arsenal & SearchSploit"
        description="Search the local, read-only SearchSploit database and import a reviewed entry into Arsenal. Import stores metadata only; nothing on this page executes exploit code."
        actions={
          <button type="button" className="btn" onClick={onBack}>
            <Icon name="arrow-right" size={14} className="arsenal-back-icon" />
            Back
          </button>
        }
      />

      {error ? <ErrorBanner title="SearchSploit failed" message={error} /> : null}

      {notice ? (
        <div className="notice" role="status">
          <Icon name="info" size={14} />
          <span>{notice}</span>
        </div>
      ) : null}

      {templates.error ? <ErrorBanner title="Arsenal templates failed" message={templates.error} /> : null}
      {templates.notice ? (
        <div className="notice" role="status">
          <Icon name="info" size={14} />
          <span>{templates.notice}</span>
        </div>
      ) : null}

      <Section
        title="Curated templates"
        description="Mode-filtered command templates with typed variables. Preview resolves the argv first; running requires confirmation and re-checks the global Safety Mode."
        actions={
          <Badge tone="accent" icon="terminal">
            {allowedTemplates.length} available in {safetyMode}
          </Badge>
        }
      >
        {allowedTemplates.length > 0 ? (
          <div className="tool-card-list">
            {allowedTemplates.map((template) => (
              <TemplateRunnerCard
                key={template.id}
                template={template}
                controller={templates}
                projectId={projectId}
              />
            ))}
          </div>
        ) : (
          <EmptyState
            icon="terminal"
            title={templates.loading ? "Loading templates…" : "No templates in this Safety Mode"}
            description="Templates whose required Safety Mode is above the current mode are hidden, not shown with a lock."
          />
        )}
        {templates.runs.length > 0 ? (
          <div className="table-wrap arsenal-table-wrap">
            <table className="data-table arsenal-table" aria-label="Arsenal run history">
              <thead>
                <tr>
                  <th scope="col">Template</th>
                  <th scope="col">Mode</th>
                  <th scope="col">Arguments</th>
                  <th scope="col">Job</th>
                  <th scope="col">Started</th>
                </tr>
              </thead>
              <tbody>
                {templates.runs.map((run) => (
                  <tr key={run.id}>
                    <td data-label="Template">{run.name}</td>
                    <td data-label="Mode">
                      <Badge tone={run.mode === "safe" ? "safe" : run.mode === "intrusive" ? "lab" : "danger"}>
                        {run.mode}
                      </Badge>
                    </td>
                    <td data-label="Arguments" className="cell-wrap">
                      <code className="mono">
                        {run.tool} {run.args.join(" ")}
                      </code>
                    </td>
                    <td data-label="Job" className="mono">
                      {run.jobId}
                    </td>
                    <td data-label="Started">
                      <time className="mono" dateTime={importedIso(run.startedAt)}>
                        {formatImportedAt(run.startedAt)}
                      </time>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        ) : null}
      </Section>

      <Section
        title="SearchSploit"
        description="Queries run against the installed SearchSploit database. Results are reference metadata, not a runnable payload."
        actions={
          <Badge tone="info" icon="hard-drive">
            Read-only
          </Badge>
        }
      >
        <form className="arsenal-search-form" onSubmit={handleSearch} noValidate>
          <div className="arsenal-search-row">
            <div className="field arsenal-query-field">
              <label htmlFor="arsenal-query">Query</label>
              <input
                id="arsenal-query"
                className="input"
                value={query}
                onChange={(event) => {
                  setQuery(event.target.value);
                  if (formError) setFormError("");
                }}
                placeholder="apache 2.4 or CVE-2021-41773"
                autoFocus
                autoComplete="off"
                autoCapitalize="off"
                spellCheck={false}
                maxLength={MAX_QUERY_LENGTH}
                enterKeyHint="search"
                aria-invalid={formError ? true : undefined}
                aria-describedby={
                  formError ? "arsenal-query-hint arsenal-query-error" : "arsenal-query-hint"
                }
              />
            </div>
            <button
              type="submit"
              className="btn btn-primary"
              disabled={searching}
              aria-busy={searching}
            >
              <Icon
                name={searching ? "refresh" : "search"}
                size={14}
                className={searching ? "arsenal-spin" : undefined}
              />
              {searching ? "Searching…" : "Search"}
            </button>
          </div>

          {formError ? (
            <p className="form-error" id="arsenal-query-error" role="alert">
              {formError}
            </p>
          ) : null}

          <p className="arsenal-field-hint" id="arsenal-query-hint">
            Product, version, title, or CVE. The database is read-only and no query leaves this
            machine.
          </p>
        </form>
      </Section>

      <Section
        title="Search results"
        description="Review the path, platform, and CVE before importing. Import is blocked when the path is already in Arsenal."
        actions={
          <>
            {searching ? (
              <Badge tone="info" icon="activity">
                Searching
              </Badge>
            ) : null}
            <Badge tone="neutral">{results.length} found</Badge>
          </>
        }
      >
        {results.length > 0 ? (
          <div className="table-wrap arsenal-table-wrap">
            <table
              className="data-table arsenal-table arsenal-results-table"
              aria-label="SearchSploit results"
            >
              <thead>
                <tr>
                  <th scope="col">Title</th>
                  <th scope="col">Path</th>
                  <th scope="col">Type / platform</th>
                  <th scope="col">Date</th>
                  <th scope="col">CVE</th>
                  <th scope="col">Import</th>
                </tr>
              </thead>
              <tbody>
                {results.map((hit) => {
                  const imported = isImported(hit.path, entries);
                  return (
                    <tr key={`${hit.id}:${hit.path}`}>
                      <td data-label="Title" className="cell-wrap">
                        <span className="cell-primary arsenal-title">
                          {hit.title || "Untitled entry"}
                        </span>
                        {imported ? (
                          <Badge tone="safe" icon="check">
                            In Arsenal
                          </Badge>
                        ) : null}
                      </td>
                      <td data-label="Path">
                        <code className="mono arsenal-path" title={hit.path || undefined}>
                          {hit.path ? shortPath(hit.path) : "—"}
                        </code>
                      </td>
                      <td data-label="Type / platform">
                        <span className="arsenal-type">
                          <span className="mono">{hit.kind || "—"}</span>
                          <span className="arsenal-type-divider">/</span>
                          <span className="mono">{hit.platform || "—"}</span>
                        </span>
                      </td>
                      <td data-label="Date">
                        <span className="mono">{hit.date || "—"}</span>
                      </td>
                      <td data-label="CVE">
                        <span className="arsenal-cve">{formatCve(hit.cve)}</span>
                      </td>
                      <td data-label="Import" className="arsenal-action-cell">
                        <button
                          type="button"
                          className="btn btn-sm arsenal-import"
                          onClick={() => onImport(hit)}
                          disabled={imported}
                          title={
                            imported
                              ? "Already imported into Arsenal"
                              : `Import ${hit.title || "this entry"} into Arsenal`
                          }
                        >
                          <Icon name={imported ? "check" : "plus"} size={13} />
                          {imported ? "Imported" : "Import"}
                        </button>
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
        ) : (
          <EmptyState
            icon={searching ? "activity" : error ? "triangle-alert" : "search"}
            title={emptyTitle}
            description={emptyDescription}
          />
        )}

        <p className="muted-note section-note">
          SearchSploit is a read-only local database. Importing copies the entry metadata into
          Arsenal; Crucible never opens or runs the exploit source from this page.
        </p>
      </Section>

      <Section
        title="Arsenal"
        description="Reviewed imports kept in the local data directory. M2A stores metadata only and never executes an entry."
        actions={
          <Badge tone={entries.length > 0 ? "accent" : "neutral"} icon="folder">
            {entries.length} imported
          </Badge>
        }
      >
        {entries.length > 0 ? (
          <div className="table-wrap arsenal-table-wrap">
            <table
              className="data-table arsenal-table arsenal-entries-table"
              aria-label="Arsenal entries"
            >
              <thead>
                <tr>
                  <th scope="col">Title</th>
                  <th scope="col">Path</th>
                  <th scope="col">Source</th>
                  <th scope="col">CVE</th>
                  <th scope="col">Imported</th>
                </tr>
              </thead>
              <tbody>
                {entries.map((entry) => (
                  <tr key={`${entry.id}:${entry.path}`}>
                    <td data-label="Title" className="cell-wrap">
                      <span className="cell-primary arsenal-title">
                        {entry.title || "Untitled entry"}
                      </span>
                    </td>
                    <td data-label="Path">
                      <code className="mono arsenal-path" title={entry.path || undefined}>
                        {entry.path ? shortPath(entry.path) : "—"}
                      </code>
                    </td>
                    <td data-label="Source">
                      <Badge tone="neutral">{entry.source || "unknown"}</Badge>
                    </td>
                    <td data-label="CVE">
                      <span className="arsenal-cve">{formatCve(entry.cve)}</span>
                    </td>
                    <td data-label="Imported">
                      <time className="mono" dateTime={importedIso(entry.importedAt)}>
                        {formatImportedAt(entry.importedAt)}
                      </time>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        ) : (
          <EmptyState
            icon="folder"
            title="Arsenal is empty"
            description="Import a reviewed SearchSploit result to keep its title, path, source, CVE, and import date here. No source is copied or executed."
          />
        )}

        <p className="muted-note section-note">
          Import only entries you have reviewed for an authorized target. Imported SearchSploit
          entries remain metadata; curated command templates run only through the gated section above.
        </p>
      </Section>
    </div>
  );
}
