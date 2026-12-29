"use client";

import { useEffect, useRef, useState, type FormEvent, type MouseEvent, type RefObject } from "react";

import { buttonClass } from "@/ui/kit";

const REASON_LIMIT = 500;

const TABBABLE = [
  "button:not([disabled])",
  "textarea:not([disabled])",
  "input:not([disabled])",
  "[tabindex]:not([tabindex='-1'])",
].join(", ");

/**
 * While the dialog is shown: the page behind does not scroll, the given field
 * gets the cursor, and on the way out focus returns to where it was.
 */
function useModalFocus(shown: boolean, field: RefObject<HTMLElement | null>) {
  useEffect(() => {
    if (!shown) return;
    const { body } = document;
    const opener = document.activeElement as HTMLElement | null;
    const overflowBefore = body.style.overflow;
    body.style.overflow = "hidden";
    const pending = window.setTimeout(() => field.current?.focus(), 30);

    return () => {
      window.clearTimeout(pending);
      body.style.overflow = overflowBefore;
      opener?.focus();
    };
  }, [shown, field]);
}

/** Keeps Tab inside the dialog and lets Escape dismiss it (when allowed). */
function useDialogKeys(
  shown: boolean,
  box: RefObject<HTMLElement | null>,
  dismiss: (() => void) | null,
) {
  const latestDismiss = useRef(dismiss);
  useEffect(() => {
    latestDismiss.current = dismiss;
  });

  useEffect(() => {
    if (!shown) return;

    const wrapTab = (event: KeyboardEvent) => {
      const stops = box.current?.querySelectorAll<HTMLElement>(TABBABLE);
      if (!stops?.length) return;
      const edge = event.shiftKey ? stops[0] : stops[stops.length - 1];
      const opposite = event.shiftKey ? stops[stops.length - 1] : stops[0];
      if (document.activeElement === edge) {
        event.preventDefault();
        opposite.focus();
      }
    };

    const handle = (event: KeyboardEvent) => {
      if (event.key === "Escape" && latestDismiss.current) {
        latestDismiss.current();
      } else if (event.key === "Tab") {
        wrapTab(event);
      }
    };

    window.addEventListener("keydown", handle);
    return () => window.removeEventListener("keydown", handle);
  }, [shown, box]);
}

type DenyScanModalProps = {
  open: boolean;
  scanLabel: string;
  busy: boolean;
  error: string | null;
  onClose: () => void;
  onConfirm: (reason: string) => void;
};

/** Asks for confirmation (and an optional reason) before a check is denied. */
export function DenyScanModal({ open, scanLabel, busy, error, onClose, onConfirm }: DenyScanModalProps) {
  const [reason, setReason] = useState("");
  const reasonField = useRef<HTMLTextAreaElement>(null);
  const dialog = useRef<HTMLDivElement>(null);

  // Start from an empty reason every time the dialog comes up.
  useEffect(() => {
    if (open) setReason("");
  }, [open]);

  useModalFocus(open, reasonField);
  // While a request is in flight the dialog cannot be dismissed.
  useDialogKeys(open, dialog, busy ? null : onClose);

  if (!open) return null;

  const closeFromBackdrop = (event: MouseEvent<HTMLDivElement>) => {
    const onBackdrop = event.target === event.currentTarget;
    if (onBackdrop && !busy) onClose();
  };

  const submit = (event: FormEvent) => {
    event.preventDefault();
    onConfirm(reason.trim());
  };

  return (
    <div
      onMouseDown={closeFromBackdrop}
      className="fixed inset-0 z-50 flex justify-center items-center p-4 bg-foreground/30 backdrop-blur-sm"
    >
      <div
        ref={dialog}
        role="dialog"
        aria-modal="true"
        aria-labelledby="deny-scan-title"
        aria-describedby="deny-scan-description"
        className="w-full max-w-lg p-6 bg-card border border-border rounded-2xl shadow-2xl"
      >
        <p className="micro-label">No scan will run</p>
        <h2 id="deny-scan-title" className="mt-2 text-[24px] font-semibold tracking-[-0.03em]">
          Deny {scanLabel}?
        </h2>
        <p id="deny-scan-description" className="mt-2 text-[14px] leading-6 text-muted-foreground">
          The check will be closed and kept in history. Nothing will be scanned
          or started. You can add a reason for the audit trail.
        </p>

        <form onSubmit={submit} className="mt-5">
          <label className="micro-label" htmlFor="deny-reason">
            Reason (optional)
          </label>
          <textarea
            id="deny-reason"
            ref={reasonField}
            rows={4}
            maxLength={REASON_LIMIT}
            value={reason}
            onChange={(event) => setReason(event.target.value)}
            placeholder="For example: not the right commit, or a dependency needs updating first."
            className="w-full mt-2 px-3.5 py-3 resize-none bg-background border border-border rounded-xl outline-none text-[14px] leading-6 text-foreground transition-colors placeholder:text-muted-foreground focus:border-foreground/40"
          />
          <p className="mt-1 text-[11px] text-right text-muted-foreground">
            {reason.length}/{REASON_LIMIT}
          </p>

          {error && (
            <p className="mt-3 px-3.5 py-2.5 bg-danger-soft border border-danger-text/20 rounded-xl text-[13px] text-danger-text">
              {error}
            </p>
          )}

          <div className="flex flex-wrap gap-2 justify-end mt-5">
            <button type="button" className={buttonClass("ghost", "sm")} disabled={busy} onClick={onClose}>
              Cancel
            </button>
            <button type="submit" className={buttonClass("danger", "sm")} disabled={busy}>
              {busy ? "Denying..." : "Deny scan"}
            </button>
          </div>
        </form>
      </div>
    </div>
  );
}
