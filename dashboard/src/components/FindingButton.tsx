import type { ReactNode } from "react";

interface FindingButtonProps {
  findingId: string;
  onOpen: (findingId: string) => void;
  children: ReactNode;
  className?: string;
}

/** Opens a finding in the investigation drawer. Every clickable finding uses this. */
export function FindingButton({ findingId, onOpen, children, className = "" }: FindingButtonProps) {
  return (
    <button type="button" onClick={() => onOpen(findingId)} className={`text-left hover:underline ${className}`}>
      {children}
    </button>
  );
}
