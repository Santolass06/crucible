import type { SafetyMode } from "../features/safety/model";
import { Icon } from "./Icon";
import {
  SAFETY_DESCRIPTIONS,
  SAFETY_ICONS,
  SAFETY_LABELS,
  SAFETY_MODES,
} from "./safety";

type SafetyModeControlProps = {
  value: SafetyMode;
  onChange: (mode: SafetyMode) => void;
  disabled?: boolean;
  layout?: "cards" | "segments";
  focusValue?: SafetyMode | null;
};

export function SafetyModeControl({
  value,
  onChange,
  disabled = false,
  layout = "cards",
  focusValue = null,
}: SafetyModeControlProps) {
  if (layout === "segments") {
    return (
      <div className="segmented" role="group" aria-label="Safety Mode">
        {SAFETY_MODES.map((mode) => (
          <button
            key={mode}
            type="button"
            className={`segment safety-segment safety-segment-${mode}${value === mode ? " is-active" : ""}`}
            aria-pressed={value === mode}
            disabled={disabled}
            onClick={() => onChange(mode)}
          >
            <Icon name={SAFETY_ICONS[mode]} size={14} />
            <span>{SAFETY_LABELS[mode]}</span>
          </button>
        ))}
      </div>
    );
  }

  return (
    <div className="safety-control" role="group" aria-label="Safety Mode">
      {SAFETY_MODES.map((mode) => (
        <button
          key={mode}
          type="button"
          className={`safety-option safety-option-${mode}`}
          aria-pressed={value === mode}
          disabled={disabled}
          autoFocus={focusValue === mode}
          onClick={() => onChange(mode)}
        >
          <span className="safety-option-glyph">
            <Icon name={SAFETY_ICONS[mode]} size={16} />
          </span>
          <span className="safety-option-copy">
            <strong>{SAFETY_LABELS[mode]}</strong>
            <span>{SAFETY_DESCRIPTIONS[mode]}</span>
          </span>
          {value === mode ? <Icon name="check" size={14} className="safety-option-check" /> : null}
        </button>
      ))}
    </div>
  );
}
