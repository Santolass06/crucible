import { useRef, useState, type KeyboardEvent } from "react";
import { useI18n } from "../i18n";
import { Badge, type Tone } from "./Badge";
import { Icon, type IconName } from "./Icon";

export type CommandAction = {
  id: string;
  group: string;
  label: string;
  detail?: string;
  icon: IconName;
  shortcut?: string;
  badge?: { text: string; tone: Tone };
  run: () => void | Promise<void>;
};

function actionMatches(action: CommandAction, needle: string): boolean {
  if (!needle) return true;
  const words = `${action.label} ${action.detail ?? ""} ${action.group}`
    .toLowerCase()
    .split(/[^a-z0-9]+/)
    .filter(Boolean);
  return needle.split(/\s+/).every((term) => words.some((word) => word.startsWith(term)));
}

type CommandPaletteProps = {
  actions: CommandAction[];
  searchHits: CommandAction[];
  searching: boolean;
  onClose: () => void;
  onGlobalSearch: (query: string) => void;
};

export function CommandPalette({
  actions,
  searchHits,
  searching,
  onClose,
  onGlobalSearch,
}: CommandPaletteProps) {
  const { t } = useI18n();
  const [query, setQuery] = useState("");
  const [activeIndex, setActiveIndex] = useState(0);
  const [searchedQuery, setSearchedQuery] = useState<string | null>(null);
  const inputRef = useRef<HTMLInputElement>(null);
  const closeRef = useRef<HTMLButtonElement>(null);

  const trimmedQuery = query.trim();
  const needle = trimmedQuery.toLowerCase();
  const filtered = actions.filter((action) => actionMatches(action, needle));

  const searchAction: CommandAction = {
    id: "global-search",
    group: t("palette.searchGroup"),
    label: needle
      ? t("palette.searchEverythingFor", { query: trimmedQuery })
      : t("palette.searchEverything"),
    detail: t("palette.searchDetail"),
    icon: "search",
    run: () => onGlobalSearch(trimmedQuery),
  };

  const hits = searchHits.map((hit) => ({ ...hit, group: t("palette.searchResults") }));
  const results = [...filtered, ...hits, searchAction];
  const safeIndex = Math.min(activeIndex, results.length - 1);
  const active = results[safeIndex];
  const noResults =
    searchedQuery !== null &&
    searchedQuery.length > 0 &&
    searchedQuery === trimmedQuery &&
    !searching &&
    searchHits.length === 0;

  function runResult(index: number) {
    const result = results[index];
    if (!result) return;
    if (result === searchAction) {
      setSearchedQuery(trimmedQuery);
      result.run();
      inputRef.current?.focus();
      return;
    }
    onClose();
    void result.run();
  }

  function handleInputKeyDown(event: KeyboardEvent<HTMLInputElement>) {
    if (event.key === "ArrowDown") {
      event.preventDefault();
      setActiveIndex((safeIndex + 1) % results.length);
      return;
    }
    if (event.key === "ArrowUp") {
      event.preventDefault();
      setActiveIndex((safeIndex - 1 + results.length) % results.length);
      return;
    }
    if (event.key === "Enter") {
      event.preventDefault();
      runResult(safeIndex);
    }
  }

  function handleDialogKeyDown(event: KeyboardEvent<HTMLDivElement>) {
    if (event.key === "Escape") {
      event.preventDefault();
      onClose();
      return;
    }
    if (event.key !== "Tab") return;
    event.preventDefault();
    if (document.activeElement === inputRef.current) {
      closeRef.current?.focus();
    } else {
      inputRef.current?.focus();
    }
  }

  let previousGroup = "";

  return (
    <div className="palette-layer">
      <div className="palette-scrim" role="presentation" onClick={onClose} />
      <div
        className="palette"
        role="dialog"
        aria-modal="true"
        aria-label={t("palette.title")}
        onKeyDown={handleDialogKeyDown}
      >
        <div className="palette-search">
          <Icon name="command" size={16} />
          <input
            ref={inputRef}
            autoFocus
            role="combobox"
            aria-expanded="true"
            aria-controls="palette-results"
            aria-autocomplete="list"
            aria-activedescendant={active ? `palette-result-${active.id}` : undefined}
            aria-label={t("palette.searchAria")}
            placeholder={t("palette.placeholder")}
            value={query}
            onChange={(event) => setQuery(event.target.value)}
            onKeyDown={handleInputKeyDown}
          />
          <kbd>Esc</kbd>
          <button ref={closeRef} type="button" className="icon-button" aria-label={t("palette.close")} onClick={onClose}>
            <Icon name="x" size={14} />
          </button>
        </div>
        {searching ? (
          <p className="palette-empty" role="status">
            {t("palette.searching")}
          </p>
        ) : noResults ? (
          <p className="palette-empty" role="status">
            {t("palette.noResults", { query: searchedQuery ?? "" })}
          </p>
        ) : null}
        <div id="palette-results" className="palette-results" role="listbox" aria-label={t("palette.commandsAria")}>
          {needle && filtered.length === 0 ? (
            <p className="palette-empty">
              {t("palette.noCommands", { query: trimmedQuery })}
            </p>
          ) : null}
          {results.map((result, index) => {
            const showGroup = result.group !== previousGroup;
            previousGroup = result.group;
            return (
              <div key={result.id} role="presentation">
                {showGroup ? (
                  <p className="palette-group" role="presentation">
                    {result.group}
                  </p>
                ) : null}
                <div
                  id={`palette-result-${result.id}`}
                  role="option"
                  aria-selected={index === safeIndex}
                  className={`palette-row${index === safeIndex ? " is-active" : ""}`}
                  onMouseEnter={() => setActiveIndex(index)}
                  onClick={() => runResult(index)}
                >
                  <span className="palette-row-icon">
                    <Icon name={result.icon} size={16} />
                  </span>
                  <span className="palette-row-copy">
                    <span className="palette-row-label">{result.label}</span>
                    {result.detail ? <span className="palette-row-detail">{result.detail}</span> : null}
                  </span>
                  {result.badge ? <Badge tone={result.badge.tone}>{result.badge.text}</Badge> : null}
                  {result.shortcut ? <kbd>{result.shortcut}</kbd> : null}
                </div>
              </div>
            );
          })}
        </div>
        <footer className="palette-footer">
          <span>
            <kbd>↑</kbd>
            <kbd>↓</kbd> {t("palette.navigate")}
          </span>
          <span>
            <kbd>Enter</kbd> {t("palette.run")}
          </span>
          <span>
            <kbd>Esc</kbd> {t("palette.closeHint")}
          </span>
          <span className="palette-footer-note">{t("palette.footerNote")}</span>
        </footer>
      </div>
    </div>
  );
}
