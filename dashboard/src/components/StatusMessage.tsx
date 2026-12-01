import { CircleAlert, LoaderCircle } from "lucide-react";

export function Loading({ what }: { what: string }) {
  return (
    <p role="status" className="flex items-center gap-2 p-6 text-sm text-ink-2">
      <LoaderCircle aria-hidden className="size-4 animate-spin motion-reduce:animate-none" />
      Loading {what}…
    </p>
  );
}

export function LoadFailed({ message }: { message: string }) {
  return (
    <div role="alert" className="m-4 flex max-w-2xl gap-3 rounded-lg border border-critical/40 bg-panel p-4 text-sm">
      <CircleAlert aria-hidden className="mt-0.5 size-4 shrink-0 text-critical" />
      <p>{message}</p>
    </div>
  );
}
