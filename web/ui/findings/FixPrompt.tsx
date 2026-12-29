"use client";

import { useState } from "react";
import { Check, Copy, Sparkles } from "lucide-react";

import { buttonClass, MicroLabel } from "@/ui/kit";

export async function copyText(value: string): Promise<boolean> {
  try {
    await navigator.clipboard.writeText(value);
    return true;
  } catch {
    try {
      const area = document.createElement("textarea");
      area.value = value;
      area.setAttribute("readonly", "");
      area.style.position = "fixed";
      area.style.opacity = "0";
      document.body.appendChild(area);
      area.select();
      const copied = document.execCommand("copy");
      document.body.removeChild(area);
      return copied;
    } catch {
      return false;
    }
  }
}

export function FixPrompt({ prompt }: { prompt?: string | null }) {
  const [copied, setCopied] = useState(false);
  const [preview, setPreview] = useState(false);
  const [failed, setFailed] = useState(false);

  if (!prompt) {
    return null;
  }

  async function onCopy() {
    const ok = await copyText(prompt as string);
    setCopied(ok);
    setFailed(!ok);
    if (ok) {
      window.setTimeout(() => setCopied(false), 2500);
    }
  }

  return (
    <section className="rounded-2xl border border-border bg-subtle p-5">
      <div className="flex flex-wrap items-start justify-between gap-4">
        <div className="flex min-w-0 items-start gap-3">
          <span className="flex h-9 w-9 shrink-0 items-center justify-center rounded-full bg-background text-foreground">
            <Sparkles className="h-4 w-4" />
          </span>
          <div className="min-w-0">
            <MicroLabel>Fix with your own agent</MicroLabel>
            <p className="mt-1.5 text-[14px] leading-6">
              Copy a ready-made prompt for your IDE or coding agent. It includes the
              finding, evidence, affected code, and the fix steps.
            </p>
          </div>
        </div>
        <div className="flex flex-wrap items-center gap-2">
          <button
            type="button"
            onClick={() => void onCopy()}
            className={buttonClass("primary", "md")}
          >
            {copied ? <Check className="h-4 w-4" /> : <Copy className="h-4 w-4" />}
            {copied ? "Copied" : "Copy prompt"}
          </button>
          <button
            type="button"
            onClick={() => setPreview((value) => !value)}
            className={buttonClass("outline", "md")}
          >
            {preview ? "Hide preview" : "Preview prompt"}
          </button>
        </div>
      </div>

      {failed ? (
        <p className="mt-3 text-[12.5px] text-danger-text">
          The browser blocked clipboard access. Open the preview and copy the text
          manually.
        </p>
      ) : null}

      {preview ? (
        <pre className="mt-4 max-h-96 overflow-auto rounded-xl border border-border bg-background p-4 font-mono-data text-[12px] leading-6 whitespace-pre-wrap break-words">
          {prompt}
        </pre>
      ) : null}
    </section>
  );
}
