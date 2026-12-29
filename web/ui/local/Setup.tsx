"use client";

import { Check, ChevronDown, Minus } from "lucide-react";
import Link from "next/link";
import { useEffect, useState } from "react";

import { buttonClass, Card } from "@/ui/kit";
import { api } from "@/core/api";

type Tool = { name: string; finds: string; install: string; required: boolean; installed: boolean };

type Status = {
  tools: Tool[];
  docker: boolean;
  agent: { enabled: boolean; source: string; model: string | null; base_url: string | null };
};

function Code({ children }: { children: string }) {
  return (
    <code className="font-mono-data block overflow-x-auto rounded-xl bg-[var(--tg-blush)] px-3 py-2 text-[14px] whitespace-pre">
      {children}
    </code>
  );
}

function Dot({ ok }: { ok: boolean }) {
  return (
    <span
      className={`flex h-6 w-6 shrink-0 items-center justify-center rounded-full ${
        ok ? "bg-success-soft text-success-text" : "bg-secondary text-muted-foreground"
      }`}
    >
      {ok ? <Check className="h-3.5 w-3.5" /> : <Minus className="h-3.5 w-3.5" />}
    </span>
  );
}

/* Local mode: what is installed on this machine and how to set up the rest. */
export function LocalSetup() {
  const [status, setStatus] = useState<Status | null>(null);

  useEffect(() => {
    api.get<Status>("local/status").then(setStatus).catch(() => setStatus(null));
  }, []);

  if (!status) {
    return null;
  }

  const main = status.tools.filter((tool) => tool.required);
  const ready = main.filter((tool) => tool.installed).length;
  const missing = status.tools.filter((tool) => !tool.installed);
  const needsAttention = ready < main.length || !status.agent.enabled;

  return (
    <Card className="min-w-0 overflow-hidden">
      <details className="group" open={needsAttention}>
        <summary className="flex cursor-pointer list-none items-center justify-between gap-4 px-6 py-5 sm:px-8 [&::-webkit-details-marker]:hidden">
          <span>
            <span className="block text-[26px] font-semibold tracking-[-0.02em]">Setup</span>
            <span className="mt-1 block text-[17px] text-muted-foreground">
              {ready} of {main.length} scanners installed · AI review{" "}
              {status.agent.enabled ? `on (${status.agent.model})` : "off"}
            </span>
          </span>
          <ChevronDown className="h-5 w-5 shrink-0 transition-transform duration-200 group-open:rotate-180" />
        </summary>

        <div className="grid gap-10 border-t border-border px-6 py-6 sm:px-8 lg:grid-cols-2">
          <section>
            <h3 className="text-[19px] font-semibold">1. Scanners</h3>
            <p className="mt-2 text-[17px] leading-[1.55] text-muted-foreground">
              Open-source tools that do the actual checking. A check uses every scanner it finds and skips the rest.
            </p>
            <ul className="mt-4 space-y-3">
              {status.tools.map((tool) => (
                <li key={tool.name} className="flex gap-3">
                  <Dot ok={tool.installed} />
                  <span className="min-w-0">
                    <span className="font-mono-data text-[16px] font-semibold">{tool.name}</span>
                    {tool.required ? null : <span className="text-[14px] text-muted-foreground"> · optional</span>}
                    <span className="block text-[16px] text-muted-foreground">{tool.finds}</span>
                  </span>
                </li>
              ))}
            </ul>
            {missing.length ? (
              <div className="mt-5">
                <p className="mb-2 text-[16px] font-medium">Install what is missing, then restart Tessera:</p>
                <Code>{`brew install ${missing.map((tool) => tool.name).join(" ")}`}</Code>
              </div>
            ) : null}
            <p className="mt-4 text-[16px] text-muted-foreground">
              Attacks on a running app need Docker ({status.docker ? "installed" : "not installed"}) and the full
              server setup from the docs. Local mode checks code only.
            </p>
          </section>

          <section>
            <h3 className="text-[19px] font-semibold">2. AI review with a local model</h3>
            <p className="mt-2 text-[17px] leading-[1.55] text-muted-foreground">
              Optional. A model on your machine explains each finding and writes a fix. Your code never leaves the
              computer.
            </p>
            <div className="mt-4 flex gap-3">
              <Dot ok={status.agent.enabled} />
              <span className="min-w-0 text-[16px]">
                {status.agent.enabled ? (
                  <>
                    <span className="font-semibold">On.</span>{" "}
                    <span className="text-muted-foreground">
                      Model <span className="font-mono-data">{status.agent.model}</span> at{" "}
                      <span className="font-mono-data break-all">{status.agent.base_url}</span>
                    </span>
                  </>
                ) : (
                  <>
                    <span className="font-semibold">Off.</span>{" "}
                    <span className="text-muted-foreground">Checks still run; findings come without AI notes.</span>
                  </>
                )}
              </span>
            </div>

            <p className="mt-5 mb-2 text-[16px] font-medium">1. Run a model server, for example Ollama</p>
            <Code>{`brew install ollama\nollama serve\nollama pull qwen2.5-coder:14b`}</Code>
            <p className="mt-2 text-[16px] text-muted-foreground">
              LM Studio works too: download a coder model and start its local server.
            </p>

            <p className="mt-5 mb-2 text-[16px] font-medium">2. Choose it in Settings</p>
            <Link href="/settings" className={buttonClass("outline", "sm")}>
              Open model settings
            </Link>
          </section>
        </div>
      </details>
    </Card>
  );
}
