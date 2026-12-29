"use client";

import { ChevronRight, CornerLeftUp, Folder, FolderOpen } from "lucide-react";
import { useRouter } from "next/navigation";
import { useState } from "react";

import { buttonClass, Card, fieldClass, Notice } from "@/ui/kit";
import { api } from "@/core/api";

type Listing = {
  path: string;
  parent: string | null;
  directories: { name: string; path: string }[];
};

/* Local mode: choose a folder on this machine and run a code check on it. */
export function LocalFolderPanel() {
  const router = useRouter();
  const [path, setPath] = useState("");
  const [listing, setListing] = useState<Listing | null>(null);
  const [browsing, setBrowsing] = useState(false);
  const [starting, setStarting] = useState(false);
  const [error, setError] = useState<string | null>(null);

  async function open(target?: string) {
    setError(null);
    try {
      const query = target ? `?path=${encodeURIComponent(target)}` : "";
      const next = await api.get<Listing>(`local/browse${query}`);
      setListing(next);
      setPath(next.path);
      setBrowsing(true);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Could not open that folder");
    }
  }

  async function start(event: React.FormEvent) {
    event.preventDefault();
    if (!path.trim()) {
      setError("Choose a folder first.");
      return;
    }
    setStarting(true);
    setError(null);
    try {
      const result = await api.post<{ scan_id: number }>("local/folders", { path: path.trim() });
      router.push(`/checks/${result.scan_id}`);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Could not start the check");
      setStarting(false);
    }
  }

  return (
    <Card className="min-w-0 p-6 sm:p-8">
      <h2 className="text-[26px] font-semibold tracking-[-0.02em]">Check a folder</h2>
      <p className="mt-2 max-w-[38em] text-[17px] leading-[1.55] text-muted-foreground">
        Pick the folder that holds your project. Tessera reads the files where they are and checks them for
        leaked secrets, unsafe code and vulnerable dependencies. Nothing is uploaded.
      </p>

      <form onSubmit={start} className="mt-6 flex flex-col gap-3 lg:flex-row">
        <label className="sr-only" htmlFor="folder-path">
          Folder path
        </label>
        <input
          id="folder-path"
          value={path}
          onChange={(event) => setPath(event.target.value)}
          placeholder="/Users/you/projects/my-app"
          spellCheck={false}
          className={`${fieldClass} font-mono-data h-12 min-w-0 shrink-0 rounded-full lg:flex-1 px-5 text-[16px]`}
        />
        <button
          type="button"
          onClick={() => (browsing ? setBrowsing(false) : void open(path.trim() || undefined))}
          className={buttonClass("outline", "md", "h-12")}
        >
          <FolderOpen className="h-4 w-4" />
          {browsing ? "Hide folders" : "Browse"}
        </button>
        <button type="submit" disabled={starting} className={buttonClass("primary", "md", "h-12")}>
          {starting ? "Starting..." : "Check this folder"}
        </button>
      </form>

      {error ? (
        <div className="mt-4">
          <Notice>{error}</Notice>
        </div>
      ) : null}

      {browsing && listing ? (
        <div className="mt-4 overflow-hidden rounded-2xl border border-border">
          <div className="flex items-center justify-between gap-3 border-b border-border bg-subtle px-4 py-3">
            <span className="font-mono-data min-w-0 truncate text-[14px]">{listing.path}</span>
            <button
              type="button"
              disabled={!listing.parent}
              onClick={() => listing.parent && void open(listing.parent)}
              className={buttonClass("ghost", "sm", "shrink-0")}
            >
              <CornerLeftUp className="h-4 w-4" />
              Up
            </button>
          </div>
          <ul className="max-h-72 overflow-y-auto">
            {listing.directories.map((directory) => (
              <li key={directory.path}>
                <button
                  type="button"
                  onClick={() => void open(directory.path)}
                  className="flex w-full items-center gap-3 px-4 py-2.5 text-left text-[15px] transition-colors hover:bg-[var(--tg-blush)]"
                >
                  <Folder className="h-4 w-4 shrink-0 text-[var(--tg-blue)]" />
                  <span className="min-w-0 flex-1 truncate">{directory.name}</span>
                  <ChevronRight className="h-4 w-4 shrink-0 text-muted-foreground" />
                </button>
              </li>
            ))}
            {listing.directories.length === 0 ? (
              <li className="px-4 py-4 text-[16px] text-muted-foreground">No folders inside this one.</li>
            ) : null}
          </ul>
        </div>
      ) : null}
    </Card>
  );
}
