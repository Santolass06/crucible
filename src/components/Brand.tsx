export function BrandMark({ size = 24 }: { size?: number }) {
  return (
    <svg
      aria-hidden="true"
      focusable="false"
      className="brand-mark"
      width={size}
      height={size}
      viewBox="0 0 24 24"
      fill="none"
    >
      <path d="M4 5h15l-1.4 2H4z" fill="currentColor" />
      <path
        d="M7 8.5h10l-1.1 8.3a3 3 0 0 1-3 2.7h-1.8a3 3 0 0 1-3-2.7z"
        stroke="currentColor"
        strokeWidth="1.5"
        strokeLinejoin="round"
      />
      <path d="M9.5 12.5h5" stroke="currentColor" strokeWidth="1.5" strokeLinecap="round" />
    </svg>
  );
}

export function BrandLockup({ compact = false }: { compact?: boolean }) {
  return (
    <div className={`brand-lockup${compact ? " is-compact" : ""}`}>
      <BrandMark size={22} />
      {compact ? null : <span className="brand-wordmark">Crucible</span>}
    </div>
  );
}
