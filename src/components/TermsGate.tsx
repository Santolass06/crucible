import { useState } from "react";
import termsSource from "../../TERMS.md?raw";
import { useI18n } from "../i18n";
import { BrandMark } from "./Brand";
import { TermsDocument } from "./TermsDocument";

type TermsGateProps = {
  termsVersion: string;
  accepting: boolean;
  error: string;
  onAccept: () => void;
};

export function TermsGate({ termsVersion, accepting, error, onAccept }: TermsGateProps) {
  const { t } = useI18n();
  const [accepted, setAccepted] = useState(false);

  return (
    <div className="terms-gate">
      <header className="terms-header">
        <BrandMark size={22} />
        <strong>Crucible</strong>
        <span className="terms-header-separator">/</span>
        <span>{t("terms.title")}</span>
        <span className="terms-version">{t("terms.version", { version: termsVersion })}</span>
      </header>
      <main className="terms-scroll">
        <div className="terms-column">
          <p className="terms-lead">{t("terms.lead")}</p>
          <p className="terms-language-note">{t("terms.documentEnglishNote")}</p>
          <TermsDocument markdown={termsSource} />
        </div>
      </main>
      <footer className="terms-footer">
        <div className="terms-accept-row">
          <label className="checkbox-row">
            <input
              type="checkbox"
              checked={accepted}
              disabled={accepting}
              onChange={(event) => setAccepted(event.target.checked)}
            />
            <span>{t("terms.acceptCheckbox")}</span>
          </label>
          <div className="terms-actions">
            {error ? (
              <p className="form-error" role="alert">
                {error}
              </p>
            ) : null}
            <button
              type="button"
              className="btn btn-primary"
              disabled={!accepted || accepting}
              onClick={onAccept}
            >
              {accepting ? t("terms.saving") : t("terms.accept")}
            </button>
          </div>
        </div>
      </footer>
    </div>
  );
}
