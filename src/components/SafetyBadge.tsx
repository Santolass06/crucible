import { useRef, useState } from "react";
import type { SafetyMode } from "../features/safety/model";
import { useI18n } from "../i18n";
import { Icon } from "./Icon";
import { Popover } from "./Popover";
import { SafetyModeControl } from "./SafetyModeControl";
import { SAFETY_ICONS, SAFETY_LABEL_KEYS } from "./safety";

type SafetyBadgeProps = {
  mode: SafetyMode;
  saving: boolean;
  onChange: (mode: SafetyMode) => void;
  onOpenSettings: () => void;
};

export function SafetyBadge({ mode, saving, onChange, onOpenSettings }: SafetyBadgeProps) {
  const { t } = useI18n();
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
        aria-label={t("safety.badgeAria", { mode: t(SAFETY_LABEL_KEYS[mode]) })}
        onClick={() => setOpen((value) => !value)}
      >
        <Icon name={SAFETY_ICONS[mode]} size={14} />
        <span className="safety-badge-prefix">{t("safety.badgePrefix")}</span>
        <span className="safety-badge-separator" aria-hidden="true">
          ·
        </span>
        <span>{t(SAFETY_LABEL_KEYS[mode])}</span>
      </button>
      {open ? (
        <Popover
          id="safety-popover"
          label={t("safety.label")}
          triggerRef={triggerRef}
          onClose={() => setOpen(false)}
          className="safety-popover"
        >
          <header className="popover-head">
            <div>
              <h2>{t("safety.label")}</h2>
              <p>{t("safety.scope")}</p>
            </div>
            <button type="button" className="icon-button" aria-label={t("safety.close")} onClick={close}>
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
            <span>{t("safety.noPerAction")}</span>
            <button
              type="button"
              className="btn btn-ghost btn-sm"
              onClick={() => {
                setOpen(false);
                onOpenSettings();
              }}
            >
              {t("safety.settings")}
            </button>
          </footer>
        </Popover>
      ) : null}
    </div>
  );
}
