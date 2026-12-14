import { useRef, useState, type KeyboardEvent } from "react";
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
  onClose: () => void;
  onGlobalSearch: (query: string) => void;
};

export function CommandPalette({ actions, onClose, onGlobalSearch }: CommandPaletteProps) {
  const [query, setQuery] = useState("");
  const [activeIndex, setActiveIndex] = useState(0);
  const inputRef = useRef<HTMLInputElement>(null);
  const closeRef = useRef<HTMLButtonElement>(null);

  const needle = query.trim().toLowerCase();
  const filtered = actions.filter((action) => actionMatches(action, needle));

  const searchAction: CommandAction = {
    id: "global-search",
    group: "Search",
    label: needle ? `Search everything for “${query.trim()}”` : "Search everything",
    detail: "Projects, targets, runs, findings, evidence · M1",
    icon: "search",
    run: () => onGlobalSearch(query.trim()),
  };

  const results = [...filtered, searchAction];
  const safeIndex = Math.min(activeIndex, results.length - 1);
  const active = results[safeIndex];

  function runResult(index: number) {
    const result = results[index];
    if (!result) return;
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
        aria-label="Command palette"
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
            aria-label="Search commands"
            placeholder="Search commands, projects, or actions"
            value={query}
            onChange={(event) => setQuery(event.target.value)}
            onKeyDown={handleInputKeyDown}
          />
          <kbd>Esc</kbd>
          <button ref={closeRef} type="button" className="icon-button" aria-label="Close command palette" onClick={onClose}>
            <Icon name="x" size={14} />
          </button>
        </div>
        <div id="palette-results" className="palette-results" role="listbox" aria-label="Commands">
          {needle && filtered.length === 0 ? (
            <p className="palette-empty">No commands match “{query.trim()}”. Global search is not indexed yet.</p>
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
            <kbd>↓</kbd> navigate
          </span>
          <span>
            <kbd>Enter</kbd> run
          </span>
          <span>
            <kbd>Esc</kbd> close
          </span>
          <span className="palette-footer-note">Safety Mode actions apply immediately</span>
        </footer>
      </div>
    </div>
  );
}
