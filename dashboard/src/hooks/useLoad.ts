import { useEffect, useState } from "react";
import { DataError } from "../utils/loadAnalysis";

export type LoadState<T> =
  | { status: "loading" }
  | { status: "error"; message: string }
  | { status: "ready"; data: T };

/** Run an async loader whenever ``key`` changes; ignore results that arrive after a newer request. */
export function useLoad<T>(load: (() => Promise<T>) | null, key: string): LoadState<T> {
  const [state, setState] = useState<LoadState<T>>({ status: "loading" });

  useEffect(() => {
    if (load === null) return;
    let current = true;
    setState({ status: "loading" });
    load().then(
      (data) => current && setState({ status: "ready", data }),
      (error: unknown) =>
        current &&
        setState({
          status: "error",
          message: error instanceof DataError ? error.message : "The data couldn't be read. Reload the page to try again.",
        }),
    );
    return () => {
      current = false;
    };
    // Only `key` identifies the request: callers recreate `load` on every render,
    // so depending on it would refetch endlessly.
  }, [key]);

  return state;
}
