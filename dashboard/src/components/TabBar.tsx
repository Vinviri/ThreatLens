import { useRef, type KeyboardEvent } from "react";
import { VIEWS, type View } from "../hooks/useHashRoute";

export const VIEW_LABELS: Record<View, string> = {
  overview: "Overview",
  actors: "Actors",
  campaigns: "Campaigns",
  "parse-log": "Parse log",
};

interface TabBarProps {
  current: View;
  onChange: (view: View) => void;
}

/** Tabs with the WAI-ARIA keyboard pattern: arrow keys, Home and End move between tabs. */
export function TabBar({ current, onChange }: TabBarProps) {
  const tabs = useRef<(HTMLButtonElement | null)[]>([]);

  const focusTab = (index: number) => {
    const view = VIEWS[(index + VIEWS.length) % VIEWS.length]!;
    onChange(view);
    tabs.current[VIEWS.indexOf(view)]?.focus();
  };

  const onKeyDown = (event: KeyboardEvent<HTMLButtonElement>, index: number) => {
    const moves: Record<string, number> = { ArrowRight: index + 1, ArrowLeft: index - 1, Home: 0, End: VIEWS.length - 1 };
    const target = moves[event.key];
    if (target === undefined) return;
    event.preventDefault();
    focusTab(target);
  };

  return (
    <div role="tablist" aria-label="Views" className="flex gap-5 overflow-x-auto border-b border-line px-4">
      {VIEWS.map((view, index) => {
        const selected = view === current;
        return (
          <button
            key={view}
            ref={(element) => {
              tabs.current[index] = element;
            }}
            role="tab"
            id={`tab-${view}`}
            aria-selected={selected}
            aria-controls={`panel-${view}`}
            tabIndex={selected ? 0 : -1}
            onClick={() => onChange(view)}
            onKeyDown={(event) => onKeyDown(event, index)}
            className={`whitespace-nowrap border-b-2 py-2.5 text-sm ${
              selected ? "border-ink text-ink" : "border-transparent text-ink-2 hover:text-ink"
            }`}
          >
            {VIEW_LABELS[view]}
          </button>
        );
      })}
    </div>
  );
}
