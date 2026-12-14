import { useRef, useState } from "react";
import type { SafetyMode } from "../features/safety/model";
import { Icon } from "./Icon";
import { Popover } from "./Popover";
import { SafetyModeControl } from "./SafetyModeControl";
import { SAFETY_ICONS, SAFETY_LABELS, SAFETY_SCOPE } from "./safety";

type SafetyBadgeProps = {
  mode: SafetyMode;
  saving: boolean;
  onChange: (mode: SafetyMode) => void;
  onOpenSettings: () => void;
};

export function SafetyBadge({ mode, saving, onChange, onOpenSettings }: SafetyBadgeProps) {
  const [open, setOpen] = useState(false);
  const triggerRef = useRef<HTMLButtonElement>(null);

  function close() {
    setOpen(false);
    triggerRef.current?.focus();
  }

  function select(next: SafetyMode) {
    onChange(next);
    close();
  }

  return (
    <div className="popover-anchor">
      <button
        ref={triggerRef}
        type="button"
        className={`safety-badge safety-badge-${mode}`}
        aria-haspopup="dialog"
        aria-expanded={open}
        aria-controls="safety-popover"
        aria-label={`Safety Mode: ${SAFETY_LABELS[mode]}. Normal-app CVE checks. Open Safety Mode.`}
        onClick={() => setOpen((value) => !value)}
      >
        <Icon name={SAFETY_ICONS[mode]} size={14} />
        <span className="safety-badge-prefix">Normal app</span>
        <span className="safety-badge-separator" aria-hidden="true">
          ·
        </span>
        <span>{SAFETY_LABELS[mode]}</span>
      </button>
      {open ? (
        <Popover
          id="safety-popover"
          label="Safety Mode"
          triggerRef={triggerRef}
          onClose={() => setOpen(false)}
          className="safety-popover"
        >
          <header className="popover-head">
            <div>
              <h2>Safety Mode</h2>
              <p>{SAFETY_SCOPE}</p>
            </div>
            <button type="button" className="icon-button" aria-label="Close Safety Mode" onClick={close}>
              <Icon name="x" size={14} />
            </button>
          </header>
          <SafetyModeControl
            value={mode}
            onChange={select}
            disabled={saving}
            focusValue={mode}
          />
          <footer className="popover-foot">
            <span>No per-action consent. Switching to Safe cancels normal-app jobs above the new mode.</span>
            <button
              type="button"
              className="btn btn-ghost btn-sm"
              onClick={() => {
                setOpen(false);
                onOpenSettings();
              }}
            >
              Settings
            </button>
          </footer>
        </Popover>
      ) : null}
    </div>
  );
}
