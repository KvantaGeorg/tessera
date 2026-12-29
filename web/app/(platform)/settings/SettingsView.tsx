"use client";

import { ShieldCheck } from "lucide-react";
import { useEffect, useState, type ReactNode } from "react";

import { buttonClass, Card, fieldClass, LoadingLine, MicroLabel, Notice, PageHeader } from "@/ui/kit";
import { LocalModelCard } from "@/ui/local/ModelCard";

/** Local installs pick a model on the machine; hosted ones pick from the server's list. */
export default function SettingsView({ localMode = false }: { localMode?: boolean }) {
  return localMode ? <OnThisMachine /> : <FromServerList />;
}

function OnThisMachine() {
  return (
    <div>
      <PageHeader
        description="Choose the model on this machine that reviews findings and writes fixes."
        title="Settings"
      />
      <div className="mt-8">
        <LocalModelCard />
      </div>
    </div>
  );
}

/* ---- hosted: provider and model from the allowlist ----------------------- */

type Choice = { provider: string; model: string };

type AgentSettings = Choice & {
  source: "default" | "override";
  default: Choice;
  allowed: (Choice & { label: string })[];
  updated_at: string | null;
};

const ENDPOINT = "/api/settings/agent";

/** Loads the saved choice, tracks edits to it and saves them back. */
function useAgentSettings() {
  const [saved, setSaved] = useState<AgentSettings | null>(null);
  const [draft, setDraft] = useState<Choice>({ provider: "", model: "" });
  const [failure, setFailure] = useState<string | null>(null);
  const [confirmation, setConfirmation] = useState<string | null>(null);
  const [saving, setSaving] = useState(false);

  /** Takes the server's answer as the new truth, for the form too. */
  const adopt = (fresh: AgentSettings) => {
    setSaved(fresh);
    setDraft({ provider: fresh.provider, model: fresh.model });
  };

  useEffect(() => {
    const load = async () => {
      const reply = await fetch(ENDPOINT, { cache: "no-store" });
      if (!reply.ok) {
        throw new Error(`Settings request failed with ${reply.status}`);
      }
      adopt((await reply.json()) as AgentSettings);
    };
    load().catch((problem: Error) => setFailure(problem.message));
  }, []);

  const allowed = saved?.allowed ?? [];

  return {
    saved,
    draft,
    failure,
    confirmation,
    saving,
    providers: [...new Set(allowed.map((entry) => entry.provider))],
    models: allowed.filter((entry) => entry.provider === draft.provider).map((entry) => entry.model),

    /** Switching provider also moves the model to that provider's first one. */
    pickProvider(provider: string) {
      const first = allowed.find((entry) => entry.provider === provider);
      setDraft({ provider, model: first?.model ?? "" });
      setConfirmation(null);
    },

    pickModel(model: string) {
      setDraft((current) => ({ ...current, model }));
      setConfirmation(null);
    },

    async save() {
      setSaving(true);
      setFailure(null);
      setConfirmation(null);
      try {
        const reply = await fetch(ENDPOINT, {
          method: "PUT",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ provider: draft.provider, model: draft.model }),
        });
        const answer = (await reply.json()) as AgentSettings & { detail?: string };
        if (!reply.ok) {
          throw new Error(answer.detail ?? `Save failed with ${reply.status}`);
        }
        adopt(answer);
        setConfirmation("Agent settings saved.");
      } catch (problem) {
        setFailure(problem instanceof Error ? problem.message : "Could not save settings");
      } finally {
        setSaving(false);
      }
    },
  };
}

type DropdownProps = {
  caption: string;
  value: string;
  choices: string[];
  onPick: (value: string) => void;
};

function Dropdown({ caption, value, choices, onPick }: DropdownProps) {
  return (
    <label className="flex flex-col gap-2">
      <span className="micro-label">{caption}</span>
      <select
        value={value}
        className={`${fieldClass} w-full`}
        onChange={(event) => onPick(event.target.value)}
      >
        {choices.map((choice) => (
          <option value={choice} key={choice}>
            {choice}
          </option>
        ))}
      </select>
    </label>
  );
}

function Fact({ name, valueClass, children }: { name: string; valueClass: string; children: ReactNode }) {
  return (
    <div>
      <MicroLabel>{name}</MicroLabel>
      <dd className={`mt-1 ${valueClass}`}>{children}</dd>
    </div>
  );
}

function FromServerList() {
  const agent = useAgentSettings();
  const { saved, draft } = agent;
  const stillLoading = !saved && !agent.failure;
  const incomplete = !draft.provider || !draft.model;

  return (
    <div>
      <PageHeader
        description="Choose the provider and model used for bounded analysis runs. Only options on the server-side allowlist can be saved."
        title="Agent settings"
      />

      <Card className="p-6 mt-8">
        {agent.failure && (
          <div className="mb-5">
            <Notice>{agent.failure}</Notice>
          </div>
        )}
        {agent.confirmation && (
          <div className="mb-5">
            <Notice tone="success">{agent.confirmation}</Notice>
          </div>
        )}

        {stillLoading && <LoadingLine>Loading agent options...</LoadingLine>}

        {saved && (
          <>
            <div className="grid gap-5 md:grid-cols-2">
              <Dropdown
                caption="Provider"
                value={draft.provider}
                choices={agent.providers}
                onPick={agent.pickProvider}
              />
              <Dropdown
                caption="Model"
                value={draft.model}
                choices={agent.models}
                onPick={agent.pickModel}
              />
            </div>

            <div className="flex flex-col gap-4 mt-6 pt-5 border-t border-border sm:flex-row sm:justify-between sm:items-end">
              <dl className="grid grid-cols-3 gap-6 text-sm">
                <Fact name="Active source" valueClass="font-medium capitalize">
                  {saved.source}
                </Fact>
                <Fact name="Default" valueClass="font-mono-data text-[13px]">
                  {saved.default.provider} / {saved.default.model}
                </Fact>
                <Fact name="Allowlisted" valueClass="font-mono-data">
                  {saved.allowed.length} model{saved.allowed.length === 1 ? "" : "s"}
                </Fact>
              </dl>
              <button
                type="button"
                className={buttonClass("primary", "md")}
                disabled={agent.saving || incomplete}
                onClick={agent.save}
              >
                {agent.saving ? "Saving..." : "Save agent settings"}
              </button>
            </div>
          </>
        )}
      </Card>

      <div className="flex gap-3 items-start mt-4 p-5 bg-subtle rounded-2xl text-[13px] leading-6 text-muted-foreground">
        <ShieldCheck className="shrink-0 w-4 h-4 mt-0.5 text-success-text" />
        The API accepts only values listed here. Provider endpoints are fixed by the
        server and cannot be supplied by the browser.
      </div>
    </div>
  );
}
