"use client";

import { useEffect, useRef, useState } from "react";

/** The text to show for a failure: its own message, or a fallback for non-errors. */
export function messageOf(problem: unknown, fallback: string): string {
  return problem instanceof Error ? problem.message : fallback;
}

/**
 * Fetches a value when the component appears and again every few seconds, so
 * a screen follows work that is still going on. `error` is cleared by the next
 * successful fetch; `loading` is true only until the first attempt ends.
 */
export function usePolled<T>(
  fetcher: () => Promise<T>,
  failText: string,
  everyMs = 4000,
  /** Polling starts over whenever this value changes (for example an id). */
  subject: string | number = "",
) {
  const [data, setData] = useState<T | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [loading, setLoading] = useState(true);

  const latestFetcher = useRef(fetcher);
  useEffect(() => {
    latestFetcher.current = fetcher;
  });

  useEffect(() => {
    // Answers that arrive after the component is gone are dropped.
    let mounted = true;
    const refresh = async () => {
      let failure: string | null = null;
      let fresh: T | undefined;
      try {
        fresh = await latestFetcher.current();
      } catch (problem) {
        failure = messageOf(problem, failText);
      }
      if (!mounted) return;
      if (failure === null) setData(fresh as T);
      setError(failure);
      setLoading(false);
    };

    void refresh();
    const timer = setInterval(refresh, everyMs);
    return () => {
      mounted = false;
      clearInterval(timer);
    };
  }, [everyMs, failText, subject]);

  return { data, setData, error, setError, loading };
}
