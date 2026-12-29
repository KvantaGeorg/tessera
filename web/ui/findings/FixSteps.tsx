import { CheckCircle2, FileCode2, ListChecks, Wrench } from "lucide-react";

import { FixPrompt } from "@/ui/findings/FixPrompt";
import { Card, MicroLabel } from "@/ui/kit";

export type RemediationCode = {
  file?: string | null;
  line_start?: number | null;
  line_end?: number | null;
  snippet: string;
};

export type RemediationGuide = {
  what_is_wrong: string;
  why_it_matters?: string | null;
  steps: string[];
  vulnerable_code?: RemediationCode | null;
  fixed_code?: string | null;
  diff?: string | null;
  verification?: string | null;
};

function CodeBlock({ code }: { code: string }) {
  return (
    <pre className="mt-3 max-h-96 overflow-auto rounded-xl border border-border bg-subtle p-4 font-mono-data text-[12.5px] leading-6 whitespace-pre-wrap break-words">
      {code}
    </pre>
  );
}

export function RemediationWalkthrough({
  guide,
  summary,
  prompt,
}: {
  guide: RemediationGuide;
  summary?: string | null;
  prompt?: string | null;
}) {
  const vulnerable = guide.vulnerable_code;
  return (
    <Card className="overflow-hidden">
      <div className="flex items-start gap-3 border-b border-border bg-subtle px-6 py-4">
        <span className="flex h-9 w-9 shrink-0 items-center justify-center rounded-full bg-success-soft text-success-text">
          <Wrench className="h-4 w-4" />
        </span>
        <div>
          <p className="text-[15px] font-semibold">How to fix it</p>
          <p className="mt-0.5 text-[13px] text-muted-foreground">
            A walkthrough from the vulnerable line to a concrete fix.
          </p>
        </div>
      </div>

      <div className="grid gap-6 p-6">
        <FixPrompt prompt={prompt} />

        {summary ? (
          <p className="rounded-xl border border-success-border/50 bg-success-soft px-4 py-3 text-[14px] leading-6">
            {summary}
          </p>
        ) : null}

        <section>
          <MicroLabel>What is wrong</MicroLabel>
          <p className="mt-2 text-[15px] leading-7">{guide.what_is_wrong}</p>
          {guide.why_it_matters ? (
            <p className="mt-2 text-[14px] leading-6 text-muted-foreground">
              {guide.why_it_matters}
            </p>
          ) : null}
        </section>

        <section>
          <div className="flex items-center gap-2">
            <ListChecks className="h-4 w-4 text-muted-foreground" />
            <MicroLabel>Step-by-step fix</MicroLabel>
          </div>
          <ol className="mt-3 grid gap-2">
            {guide.steps.map((step, index) => (
              <li key={`${index}-${step.slice(0, 24)}`} className="flex items-start gap-3 text-[14px] leading-6">
                <span className="flex h-6 w-6 shrink-0 items-center justify-center rounded-full bg-secondary font-mono-data text-[11px] font-semibold">
                  {index + 1}
                </span>
                <span>{step}</span>
              </li>
            ))}
          </ol>
        </section>

        {vulnerable?.snippet ? (
          <section>
            <div className="flex items-center gap-2">
              <FileCode2 className="h-4 w-4 text-muted-foreground" />
              <MicroLabel>Vulnerable code</MicroLabel>
            </div>
            <p className="mt-2 font-mono-data text-[12px] font-semibold">
              {vulnerable.file ?? "affected file"}
              {vulnerable.line_start
                ? `:${vulnerable.line_start}${
                    vulnerable.line_end && vulnerable.line_end !== vulnerable.line_start
                      ? `-${vulnerable.line_end}`
                      : ""
                  }`
                : ""}
            </p>
            <CodeBlock code={vulnerable.snippet} />
          </section>
        ) : null}

        {guide.fixed_code ? (
          <section>
            <div className="flex items-center gap-2">
              <CheckCircle2 className="h-4 w-4 text-success-text" />
              <MicroLabel>Suggested fix</MicroLabel>
            </div>
            <CodeBlock code={guide.fixed_code} />
          </section>
        ) : null}

        {guide.diff ? (
          <section>
            <MicroLabel>Suggested patch</MicroLabel>
            <CodeBlock code={guide.diff} />
          </section>
        ) : null}

        {guide.verification ? (
          <section className="rounded-xl border border-border px-4 py-3">
            <MicroLabel>Verify the fix</MicroLabel>
            <p className="mt-2 text-[14px] leading-6">{guide.verification}</p>
          </section>
        ) : null}
      </div>
    </Card>
  );
}
