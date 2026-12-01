// The current view lives in the URL hash
// ("#/actors/203.0.113.70?scenario=...&finding=fnd-..."), so links can be shared, the back
// button works, and the static site needs no server-side routing. Anything unexpected in
// the hash falls back to safe defaults.

import { useCallback, useEffect, useState } from "react";

export const VIEWS = ["overview", "actors", "campaigns", "parse-log"] as const;
export type View = (typeof VIEWS)[number];

export interface Route {
  view: View;
  /** The record the view focuses on: an actor IP or a campaign ID. */
  id: string | null;
  scenario: string | null;
  /** The finding open in the investigation drawer. */
  finding: string | null;
}

const SCENARIO_PATTERN = /^[a-z0-9][a-z0-9_]{0,63}$/;
const FINDING_PATTERN = /^fnd-[0-9a-f]{16}$/;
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

function matching(value: string | null, pattern: RegExp): string | null {
  return value !== null && pattern.test(value) ? value : null;
}

export function parseHashRoute(hash: string): Route {
  const body = hash.replace(/^#\/?/, "");
  const [path = "", query = ""] = body.split("?", 2);
  const [viewPart = "", idPart] = path.split("/", 2);
  const params = new URLSearchParams(query);
  const scenario = matching(params.get("scenario"), SCENARIO_PATTERN);
  const finding = matching(params.get("finding"), FINDING_PATTERN);
  if (!isView(viewPart)) return { view: "overview", id: null, scenario, finding };
  return { view: viewPart, id: decodeId(idPart), scenario, finding };
}

export function formatHashRoute(route: Route): string {
  let hash = `#/${route.view}`;
  if (route.id) hash += `/${encodeURIComponent(route.id)}`;
  const params = new URLSearchParams();
  if (route.scenario) params.set("scenario", route.scenario);
  if (route.finding) params.set("finding", route.finding);
  const query = params.toString();
  return query ? `${hash}?${query}` : hash;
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
