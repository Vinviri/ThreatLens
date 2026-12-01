// The current view lives in the URL hash ("#/actors/203.0.113.70?scenario=..."), so
// links can be shared and the static site needs no server-side routing.
// Anything unexpected in the hash falls back to safe defaults.

import { useCallback, useEffect, useState } from "react";

export const VIEWS = ["overview", "actors", "campaigns", "parse-log"] as const;
export type View = (typeof VIEWS)[number];

export interface Route {
  view: View;
  id: string | null;
  scenario: string | null;
}

const SCENARIO_PATTERN = /^[a-z0-9][a-z0-9_]{0,63}$/;
const MAX_ID_LENGTH = 200;

function isView(value: string): value is View {
  return (VIEWS as readonly string[]).includes(value);
}

function decodeId(raw: string | undefined): string | null {
  if (!raw) return null;
  try {
    const decoded = decodeURIComponent(raw);
    return decoded.length > 0 && decoded.length <= MAX_ID_LENGTH ? decoded : null;
  } catch {
    return null;
  }
}

export function parseHashRoute(hash: string): Route {
  const body = hash.replace(/^#\/?/, "");
  const [path = "", query = ""] = body.split("?", 2);
  const [viewPart = "", idPart] = path.split("/", 2);
  const scenario = new URLSearchParams(query).get("scenario");
  if (!isView(viewPart)) {
    return { view: "overview", id: null, scenario: scenario && SCENARIO_PATTERN.test(scenario) ? scenario : null };
  }
  return {
    view: viewPart,
    id: decodeId(idPart),
    scenario: scenario && SCENARIO_PATTERN.test(scenario) ? scenario : null,
  };
}

export function formatHashRoute(route: Route): string {
  let hash = `#/${route.view}`;
  if (route.id) hash += `/${encodeURIComponent(route.id)}`;
  if (route.scenario) hash += `?scenario=${encodeURIComponent(route.scenario)}`;
  return hash;
}

/** The parsed hash route plus a function to navigate to another route. */
export function useHashRoute(): [Route, (route: Route) => void] {
  const [route, setRoute] = useState<Route>(() => parseHashRoute(window.location.hash));

  useEffect(() => {
    const onHashChange = () => setRoute(parseHashRoute(window.location.hash));
    window.addEventListener("hashchange", onHashChange);
    return () => window.removeEventListener("hashchange", onHashChange);
  }, []);

  const navigate = useCallback((next: Route) => {
    const hash = formatHashRoute(next);
    if (window.location.hash !== hash) window.location.hash = hash;
    setRoute(next);
  }, []);

  return [route, navigate];
}
