"use client";

import { useState } from "react";
import { Check, Copy, Loader2 } from "lucide-react";

import { copyText } from "@/ui/findings/FixPrompt";
import { buttonClass } from "@/ui/kit";
import { api } from "@/core/api";

type ScanPrompt = {
  prompt: string;
  issue_count: number;
  included_issue_count: number;
  truncated: boolean;
};

export function ScanFixPrompt({ scanId, issueCount }: { scanId: number; issueCount: number }) {
  const [state, setState] = useState<"idle" | "loading" | "copied" | "error">("idle");
  const [message, setMessage] = useState("");

  if (!issueCount) return null;

  async function copyAll() {
    setState("loading");
    setMessage("");
    try {
      const data = await api.get<ScanPrompt>(`scans/${scanId}/fix-prompt`);
      const copied = await copyText(data.prompt);
      if (!copied) {
        setState("error");
        setMessage("Clipboard access was blocked. Open the scan in a browser tab and try again.");
        return;
      }
      setState("copied");
      setMessage(
        data.truncated
          ? `Copied a size-limited prompt with ${data.included_issue_count} of ${data.issue_count} issues.`
          : `Copied the scan-wide prompt with ${data.issue_count} issues.`,
      );
      window.setTimeout(() => {
        setState("idle");
        setMessage("");
      }, 3500);
    } catch (error) {
      setState("error");
      setMessage(error instanceof Error ? error.message : "Could not build the prompt.");
    }
  }

  return (
    <div className="flex min-w-0 flex-col items-end gap-1.5">
      <button
        type="button"
        onClick={() => void copyAll()}
        disabled={state === "loading"}
        title="Copy one prompt covering the grouped issues in this scan"
        className={buttonClass("outline", "sm")}
      >
        {state === "loading" ? (
          <Loader2 className="h-3.5 w-3.5 animate-spin" />
        ) : state === "copied" ? (
          <Check className="h-3.5 w-3.5" />
        ) : (
          <Copy className="h-3.5 w-3.5" />
        )}
        {state === "loading" ? "Building prompt..." : state === "copied" ? "Copied all" : "Copy all fixes"}
      </button>
      {message ? (
        <p
          aria-live="polite"
          className={`max-w-[320px] text-right text-[11px] leading-4 ${
            state === "error" ? "text-danger-text" : "text-muted-foreground"
          }`}
        >
          {message}
        </p>
      ) : null}
    </div>
  );
}
