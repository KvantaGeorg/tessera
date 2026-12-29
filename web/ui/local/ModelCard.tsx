"use client";

import { useEffect, useState } from "react";

import { buttonClass, Card, fieldClass, LoadingLine, Notice } from "@/ui/kit";
import { api } from "@/core/api";

type Agent = { enabled: boolean; source: "saved" | "startup" | "off"; model: string | null; base_url: string | null };

const presets = [
  { label: "Ollama", url: "http://127.0.0.1:11434/v1" },
  { label: "LM Studio", url: "http://127.0.0.1:1234/v1" },
];

function message(err: unknown, fallback: string): string {
  return err instanceof Error ? err.message : fallback;
}

/* Local mode: pick the model server on this machine and the model it should run. */
export function LocalModelCard() {
  const [agent, setAgent] = useState<Agent | null>(null);
  const [baseUrl, setBaseUrl] = useState(presets[0].url);
  const [model, setModel] = useState("");
  const [models, setModels] = useState<string[] | null>(null);
  const [busy, setBusy] = useState<"find" | "save" | "off" | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [saved, setSaved] = useState(false);

  useEffect(() => {
    api
      .get<Agent>("local/model")
      .then((value) => {
        setAgent(value);
        if (value.base_url) setBaseUrl(value.base_url);
        if (value.model) setModel(value.model);
      })
      .catch((err) => setError(message(err, "Could not load the model settings")));
  }, []);

  function changeUrl(next: string) {
    setBaseUrl(next);
    setModels(null);
    setSaved(false);
  }

  async function findModels() {
    setBusy("find");
    setError(null);
    setSaved(false);
    try {
      const result = await api.get<{ models: string[] }>(`local/models?base_url=${encodeURIComponent(baseUrl)}`);
      setModels(result.models);
      if (result.models.length === 0) {
        setError("The server is running but has no models. Download one first.");
      } else if (!result.models.includes(model)) {
        setModel(result.models[0]);
      }
    } catch (err) {
      setModels(null);
      setError(message(err, "Could not reach the model server"));
    } finally {
      setBusy(null);
    }
  }

  async function save(nextModel: string) {
    setBusy(nextModel ? "save" : "off");
    setError(null);
    try {
      setAgent(await api.put<Agent>("local/model", { base_url: baseUrl, model: nextModel }));
      setSaved(Boolean(nextModel));
    } catch (err) {
      setError(message(err, "Could not save the model"));
    } finally {
      setBusy(null);
    }
  }

  return (
    <Card className="min-w-0 p-6 sm:p-8">
      <h2 className="text-[26px] font-semibold tracking-[-0.02em]">AI review model</h2>
      <p className="mt-2 max-w-[38em] text-[17px] leading-[1.55] text-muted-foreground">
        A model running on this machine explains each finding and drafts a fix. Only addresses on this computer are
        accepted, so your code is never sent anywhere else.
      </p>

      {agent ? (
        <p className="mt-5 inline-flex flex-wrap items-center gap-2 rounded-full bg-secondary px-4 py-2 text-[16px]">
          <span
            className={`h-2 w-2 rounded-full ${agent.source === "off" ? "bg-muted-foreground" : "bg-success-text"}`}
          />
          {agent.source === "off" ? (
            "Off. Checks run without AI notes."
          ) : (
            <>
              On: <span className="font-mono-data">{agent.model}</span>
              {agent.source === "startup" ? <span className="text-muted-foreground">(set when started)</span> : null}
            </>
          )}
        </p>
      ) : !error ? (
        <div className="mt-5">
          <LoadingLine>Loading...</LoadingLine>
        </div>
      ) : null}

      <div className="mt-7 grid gap-6">
        <div>
          <label htmlFor="model-url" className="text-[16px] font-medium">
            1. Model server address
          </label>
          <div className="mt-2 flex flex-col gap-3 lg:flex-row">
            <input
              id="model-url"
              value={baseUrl}
              onChange={(event) => changeUrl(event.target.value)}
              spellCheck={false}
              className={`${fieldClass} font-mono-data h-12 min-w-0 shrink-0 rounded-full lg:flex-1 px-5 text-[16px]`}
            />
            <button
              type="button"
              onClick={() => void findModels()}
              disabled={busy !== null || !baseUrl.trim()}
              className={buttonClass("outline", "md", "h-12")}
            >
              {busy === "find" ? "Looking..." : "Find models"}
            </button>
          </div>
          <div className="mt-3 flex flex-wrap gap-2">
            {presets.map((preset) => (
              <button
                key={preset.url}
                type="button"
                onClick={() => changeUrl(preset.url)}
                className={`rounded-full px-3 py-1.5 text-[14px] font-medium transition-colors ${
                  baseUrl === preset.url ? "bg-foreground text-background" : "bg-secondary hover:bg-foreground/10"
                }`}
              >
                {preset.label}
              </button>
            ))}
          </div>
        </div>

        <div>
          <label htmlFor="model-name" className="text-[16px] font-medium">
            2. Model
          </label>
          <div className="mt-2">
            {models && models.length ? (
              <select
                id="model-name"
                value={model}
                onChange={(event) => {
                  setModel(event.target.value);
                  setSaved(false);
                }}
                className={`${fieldClass} font-mono-data h-12 w-full rounded-full px-5 text-[16px]`}
              >
                {models.map((item) => (
                  <option key={item} value={item}>
                    {item}
                  </option>
                ))}
              </select>
            ) : (
              <input
                id="model-name"
                value={model}
                onChange={(event) => {
                  setModel(event.target.value);
                  setSaved(false);
                }}
                placeholder="Press Find models, or type the name: qwen2.5-coder:14b"
                spellCheck={false}
                className={`${fieldClass} font-mono-data h-12 w-full rounded-full px-5 text-[16px]`}
              />
            )}
          </div>
        </div>
      </div>

      {error ? (
        <div className="mt-5">
          <Notice>{error}</Notice>
        </div>
      ) : null}
      {saved ? (
        <div className="mt-5">
          <Notice tone="success">Saved. The next check will use this model.</Notice>
        </div>
      ) : null}

      <div className="mt-7 flex flex-wrap gap-3">
        <button
          type="button"
          onClick={() => void save(model.trim())}
          disabled={busy !== null || !model.trim() || !baseUrl.trim()}
          className={buttonClass("primary", "md", "h-12")}
        >
          {busy === "save" ? "Saving..." : "Use this model"}
        </button>
        {agent?.source === "saved" ? (
          <button
            type="button"
            onClick={() => void save("")}
            disabled={busy !== null}
            className={buttonClass("outline", "md", "h-12")}
          >
            {busy === "off" ? "Turning off..." : "Turn off"}
          </button>
        ) : null}
      </div>
    </Card>
  );
}
