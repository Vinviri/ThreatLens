import type { ReactNode } from "react";

interface PanelProps {
  title: string;
  aside?: ReactNode;
  children: ReactNode;
  className?: string;
}

/** A titled section of a view. */
export function Panel({ title, aside, children, className = "" }: PanelProps) {
  return (
    <section aria-label={title} className={`rounded-lg border border-line bg-panel p-3 ${className}`}>
      <div className="mb-1.5 flex flex-wrap items-baseline justify-between gap-x-3 gap-y-0.5">
        <h2 className="text-sm font-medium">{title}</h2>
        {aside && <div className="min-w-0 text-xs text-ink-2">{aside}</div>}
      </div>
      {children}
    </section>
  );
}
