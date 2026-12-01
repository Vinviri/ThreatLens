import type { AttackSummary } from "../features/actors/actorModel";

/** ATT&CK tactic/technique badges; rules that deliberately have no technique show their note. */
export function AttackBadges({ attack }: { attack: AttackSummary }) {
  if (attack.techniques.length === 0 && attack.unmapped.length === 0) {
    return <p className="text-xs text-ink-2">No ATT&CK mapping yet.</p>;
  }
  return (
    <div className="flex flex-wrap gap-1.5">
      {attack.techniques.map((t) => (
        <span
          key={t.technique}
          title={`Rules: ${t.rules.join(", ")}`}
          className="rounded border border-line-strong px-1.5 text-[11px] leading-5 text-ink"
        >
          {t.tactic ? `${t.tactic} / ` : ""}
          {t.technique}
        </span>
      ))}
      {attack.unmapped.map((u) => (
        <span key={u.rule_id} title={u.note} className="rounded border border-dashed border-line-strong px-1.5 text-[11px] leading-5 text-ink-2">
          {u.rule_id}: no technique
        </span>
      ))}
    </div>
  );
}
