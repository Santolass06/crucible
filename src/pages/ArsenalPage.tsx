import { useState, type FormEvent } from "react";
import { Badge } from "../components/Badge";
import { EmptyState } from "../components/EmptyState";
import { ErrorBanner } from "../components/ErrorBanner";
import { Icon } from "../components/Icon";
import { PageHeader } from "../components/PageHeader";
import { Section } from "../components/Section";
import {
  MAX_QUERY_LENGTH,
  formatCve,
  formatImportedAt,
  isImported,
  shortPath,
  validateQuery,
} from "../features/arsenal/model";
import type { ArsenalEntry, ExploitSearchHit } from "../platform/api";
import "./arsenal.css";

type ArsenalPageProps = {
  results: ExploitSearchHit[];
  entries: ArsenalEntry[];
  searching: boolean;
  error: string;
  notice: string;
  onSearch: (query: string) => void;
  onImport: (hit: ExploitSearchHit) => void;
  onBack: () => void;
};

function importedIso(importedAt: number): string | undefined {
  if (!Number.isFinite(importedAt) || importedAt <= 0) return undefined;
  const date = new Date(importedAt);
  return Number.isNaN(date.getTime()) ? undefined : date.toISOString();
}

export function ArsenalPage({
  results,
  entries,
  searching,
  error,
  notice,
  onSearch,
  onImport,
  onBack,
}: ArsenalPageProps) {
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
          Import only entries you have reviewed for an authorized target. Templates and execution
          are a later milestone.
        </p>
      </Section>
    </div>
  );
}
