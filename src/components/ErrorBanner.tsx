import { Icon } from "./Icon";

type ErrorBannerProps = {
  message: string;
  title?: string;
  onRetry?: () => void;
  onDismiss?: () => void;
};

export function ErrorBanner({ message, title = "Action failed", onRetry, onDismiss }: ErrorBannerProps) {
  return (
    <div className="error-banner" role="alert">
      <Icon name="triangle-alert" size={16} />
      <div className="error-banner-copy">
        <strong>{title}</strong>
        <p>{message}</p>
      </div>
      <div className="error-banner-actions">
        {onRetry ? (
          <button type="button" className="btn btn-sm" onClick={onRetry}>
            <Icon name="refresh" size={14} />
            Retry
          </button>
        ) : null}
        {onDismiss ? (
          <button type="button" className="icon-button" aria-label="Dismiss error" onClick={onDismiss}>
            <Icon name="x" size={14} />
          </button>
        ) : null}
      </div>
    </div>
  );
}
