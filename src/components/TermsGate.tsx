import { useState } from "react";
import termsSource from "../../TERMS.md?raw";
import { BrandMark } from "./Brand";
import { TermsDocument } from "./TermsDocument";

type TermsGateProps = {
  termsVersion: string;
  accepting: boolean;
  error: string;
  onAccept: () => void;
};

export function TermsGate({ termsVersion, accepting, error, onAccept }: TermsGateProps) {
  const [accepted, setAccepted] = useState(false);

  return (
    <div className="terms-gate">
      <header className="terms-header">
        <BrandMark size={22} />
        <strong>Crucible</strong>
        <span className="terms-header-separator">/</span>
        <span>Terms and acceptable use</span>
        <span className="terms-version">Version {termsVersion}</span>
      </header>
      <main className="terms-scroll">
        <div className="terms-column">
          <p className="terms-lead">
            Authorized testing only. This notice is accepted once per version. The global Safety Mode
            is the only gate beyond this acceptance; there is no per-action or per-device consent
            prompt.
          </p>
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
            <span>I have read and accept the terms, safety notice, and acceptable-use policy.</span>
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
              {accepting ? "Saving…" : "Accept and continue"}
            </button>
          </div>
        </div>
      </footer>
    </div>
  );
}
