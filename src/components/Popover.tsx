import { useRef, type KeyboardEvent, type ReactNode, type RefObject } from "react";

type PopoverProps = {
  id: string;
  label: string;
  role?: "dialog" | "menu";
  className?: string;
  triggerRef: RefObject<HTMLButtonElement | null>;
  onClose: () => void;
  children: ReactNode;
};

export function Popover({
  id,
  label,
  role = "dialog",
  className,
  triggerRef,
  onClose,
  children,
}: PopoverProps) {
  const panelRef = useRef<HTMLDivElement>(null);

  function closeAndReturnFocus() {
    onClose();
    triggerRef.current?.focus();
  }

  function handleKeyDown(event: KeyboardEvent<HTMLDivElement>) {
    if (event.key === "Escape") {
      event.preventDefault();
      event.stopPropagation();
      closeAndReturnFocus();
      return;
    }
    if (event.key !== "Tab") return;
    const focusable = panelRef.current?.querySelectorAll<HTMLElement>(
      'button:not([disabled]), [href], input:not([disabled]), select:not([disabled]), textarea:not([disabled]), [tabindex]:not([tabindex="-1"])',
    );
    if (!focusable || focusable.length === 0) return;
    const first = focusable[0];
    const last = focusable[focusable.length - 1];
    if (event.shiftKey && document.activeElement === first) {
      event.preventDefault();
      last.focus();
    } else if (!event.shiftKey && document.activeElement === last) {
      event.preventDefault();
      first.focus();
    }
  }

  return (
    <>
      <div className="popover-scrim" role="presentation" onClick={closeAndReturnFocus} />
      <div
        id={id}
        ref={panelRef}
        role={role}
        aria-label={label}
        className={className ? `popover ${className}` : "popover"}
        onKeyDown={handleKeyDown}
      >
        {children}
      </div>
    </>
  );
}
