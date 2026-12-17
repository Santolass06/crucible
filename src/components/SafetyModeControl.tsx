import type { SafetyMode } from "../features/safety/model";
import { useI18n } from "../i18n";
import { Icon } from "./Icon";
import {
  SAFETY_DESCRIPTION_KEYS,
  SAFETY_ICONS,
  SAFETY_LABEL_KEYS,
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
  const { t } = useI18n();
  if (layout === "segments") {
    return (
      <div className="segmented" role="group" aria-label={t("safety.controlAria")}>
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
            <span>{t(SAFETY_LABEL_KEYS[mode])}</span>
          </button>
        ))}
      </div>
    );
  }

  return (
    <div className="safety-control" role="group" aria-label={t("safety.controlAria")}>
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
            <strong>{t(SAFETY_LABEL_KEYS[mode])}</strong>
            <span>{t(SAFETY_DESCRIPTION_KEYS[mode])}</span>
          </span>
          {value === mode ? <Icon name="check" size={14} className="safety-option-check" /> : null}
        </button>
      ))}
    </div>
  );
}
