"""Campaign correlation: link actors whose findings look like parts of one attack.

Correlation runs separately for each target:

1. **Pair evidence.** For two findings from different actors on the same target, the
   time gap between their evidence intervals must be at most ``window_seconds``. Passing
   that gate earns *same target* and *temporal proximity*. A *kill-chain handoff* is
   added when an earlier stage (for example reconnaissance) by one actor starts no later
   than a later stage (for example exploitation) by the other. A *shared payload
   signature* is added when both findings contain an identical payload. The pair score is
   the sum, capped at 100.
2. **Edges.** Between two actors, the best-scoring pair of findings is the edge.
3. **Campaigns.** Edges at or above ``campaign_threshold`` are kept, and every connected
   group of two or more actors becomes a campaign.
4. **Confidence.** The weakest edge still needed to connect all members (the minimum of
   the maximum spanning tree), never a sum of edges. It describes the evidence for the
   link, not the probability that the actors are the same attacker.

Only events attached to findings are used: the findings' evidence intervals and payload
signatures, never other activity of the actors.
"""

from __future__ import annotations

from dataclasses import dataclass, replace
from datetime import datetime
from typing import Sequence

from engine.config import CorrelationConfig, classify_level
from engine.models import (
    Actor,
    Campaign,
    CorrelationEdge,
    CorrelationEvidence,
    CorrelationEvidenceType,
    Finding,
    ip_sort_key,
    sha256_hex,
)

_MAX_SCORE = 100
_CAMPAIGN_ID_PREFIX = "cmp-"
_CAMPAIGN_ID_HEX_LENGTH = 12


@dataclass(frozen=True, slots=True)
class CorrelationResult:
    """Campaigns, every actor-pair edge that passed the gate, and actors with ``campaign_ids`` set."""

    campaigns: tuple[Campaign, ...]
    edges: tuple[CorrelationEdge, ...]
    actors: tuple[Actor, ...]


def correlate(findings: Sequence[Finding], actors: Sequence[Actor], config: CorrelationConfig) -> CorrelationResult:
    """Build correlation edges and campaigns from ``findings``.

    Campaigns are sorted by (formed_at, campaign_id), edges by (target, ip_a, ip_b), and
    actors keep their input order.
    """
    findings_by_target: dict[str, dict[str, list[Finding]]] = {}
    for finding in sorted(findings, key=lambda f: (f.timestamp, f.finding_id)):
        findings_by_target.setdefault(finding.target, {}).setdefault(finding.source_ip, []).append(finding)
    finding_by_id = {finding.finding_id: finding for finding in findings}

    edges: list[CorrelationEdge] = []
    campaigns: list[Campaign] = []
    for target in sorted(findings_by_target):
        by_actor = findings_by_target[target]
        ips = sorted(by_actor, key=ip_sort_key)
        target_edges = [
            edge
            for index, ip_a in enumerate(ips)
            for ip_b in ips[index + 1:]
            if (edge := _best_edge(by_actor[ip_a], by_actor[ip_b], config)) is not None
        ]
        edges.extend(target_edges)
        strong = [edge for edge in target_edges if edge.score >= config.campaign_threshold]
        for members, component_edges in _connected_components(strong):
            campaigns.append(_build_campaign(target, members, component_edges, finding_by_id, config))

    campaigns.sort(key=lambda campaign: (campaign.formed_at, campaign.campaign_id))
    campaign_ids: dict[str, list[str]] = {}
    for campaign in campaigns:
        for ip in campaign.actor_ips:
            campaign_ids.setdefault(ip, []).append(campaign.campaign_id)
    updated_actors = tuple(
        replace(actor, campaign_ids=tuple(sorted(campaign_ids.get(actor.source_ip, ())))) for actor in actors
    )
    return CorrelationResult(campaigns=tuple(campaigns), edges=tuple(edges), actors=updated_actors)


# --------------------------------------------------------------------------- pair evidence and edges


def _best_edge(findings_a: list[Finding], findings_b: list[Finding], config: CorrelationConfig) -> CorrelationEdge | None:
    """The best-scoring finding pair between two actors, or ``None`` if no pair passes the gate.

    Ties: higher capped score, then higher raw score, then the smallest finding IDs.
    """
    best: tuple[tuple[int, int, str, str], CorrelationEdge] | None = None
    for finding_a in findings_a:
        for finding_b in findings_b:
            evidence = _pair_evidence(finding_a, finding_b, config)
            if evidence is None:
                continue
            raw_score = sum(item.weight for item in evidence)
            score = min(raw_score, _MAX_SCORE)
            key = (-score, -raw_score, finding_a.finding_id, finding_b.finding_id)
            if best is None or key < best[0]:
                edge = CorrelationEdge(
                    ip_a=finding_a.source_ip,
                    ip_b=finding_b.source_ip,
                    target=finding_a.target,
                    finding_id_a=finding_a.finding_id,
                    finding_id_b=finding_b.finding_id,
                    score=score,
                    raw_score=raw_score,
                    confidence_level=classify_level(score, config.confidence_levels),
                    evidence=tuple(evidence),
                    detected_at=max(finding_a.timestamp, finding_b.timestamp),
                )
                best = (key, edge)
    return None if best is None else best[1]


def _pair_evidence(finding_a: Finding, finding_b: Finding, config: CorrelationConfig) -> list[CorrelationEvidence] | None:
    """Evidence linking two findings on the same target, or ``None`` if they are too far apart in time."""
    gap = _gap_seconds(finding_a, finding_b)
    if gap > config.window_seconds:
        return None
    weights = config.weights
    if gap == 0:
        timing = f"Evidence intervals overlap (limit {config.window_seconds} s)."
    else:
        timing = f"Evidence intervals are {gap:g} s apart (limit {config.window_seconds} s)."
    evidence = [
        CorrelationEvidence(CorrelationEvidenceType.SAME_TARGET, weights.same_target,
                            f"Both findings target {finding_a.target}."),
        CorrelationEvidence(CorrelationEvidenceType.TEMPORAL_PROXIMITY, weights.temporal_proximity, timing),
    ]

    handoff = _handoff(finding_a, finding_b, config.kill_chain_order)
    if handoff is not None:
        earlier, later = handoff
        evidence.append(CorrelationEvidence(
            CorrelationEvidenceType.KILL_CHAIN_HANDOFF, weights.kill_chain_handoff,
            f"{earlier.source_ip} {earlier.attack_stage} ({earlier.rule_id}, from {_iso(earlier.first_seen)}) "
            f"followed by {later.source_ip} {later.attack_stage} ({later.rule_id}, from {_iso(later.first_seen)}).",
        ))

    shared = sorted(set(finding_a.payload_signatures) & set(finding_b.payload_signatures))
    if shared:
        extra = f" ({len(shared)} shared signatures)" if len(shared) > 1 else ""
        evidence.append(CorrelationEvidence(
            CorrelationEvidenceType.SHARED_PAYLOAD_SIGNATURE, weights.shared_payload_signature,
            f"Identical payload signature {shared[0]} in {finding_a.rule_id} ({finding_a.source_ip}) "
            f"and {finding_b.rule_id} ({finding_b.source_ip}){extra}.",
        ))
    return evidence


def _gap_seconds(finding_a: Finding, finding_b: Finding) -> float:
    """Seconds between two evidence intervals; 0 when they overlap."""
    later_start = max(finding_a.first_seen, finding_b.first_seen)
    earlier_end = min(finding_a.last_seen, finding_b.last_seen)
    return max(0.0, (later_start - earlier_end).total_seconds())


def _handoff(finding_a: Finding, finding_b: Finding, stage_order: tuple[str, ...]) -> tuple[Finding, Finding] | None:
    """Return (earlier, later) if one finding's earlier stage starts no later than the other's later stage."""
    if finding_a.attack_stage is None or finding_b.attack_stage is None:
        return None
    if finding_a.attack_stage not in stage_order or finding_b.attack_stage not in stage_order:
        return None
    for earlier, later in ((finding_a, finding_b), (finding_b, finding_a)):
        if (stage_order.index(earlier.attack_stage) < stage_order.index(later.attack_stage)
                and earlier.first_seen <= later.first_seen):
            return earlier, later
    return None


# --------------------------------------------------------------------------- campaigns


class _UnionFind:
    """Disjoint sets of IP addresses (union-find with path halving)."""

    def __init__(self) -> None:
        self._parent: dict[str, str] = {}

    def find(self, ip: str) -> str:
        parent = self._parent
        parent.setdefault(ip, ip)
        while parent[ip] != ip:
            parent[ip] = parent[parent[ip]]
            ip = parent[ip]
        return ip

    def union(self, ip_a: str, ip_b: str) -> bool:
        """Join the sets of two IPs; return False if they were already in the same set."""
        root_a, root_b = self.find(ip_a), self.find(ip_b)
        if root_a == root_b:
            return False
        self._parent[root_a] = root_b
        return True


def _connected_components(edges: list[CorrelationEdge]) -> list[tuple[tuple[str, ...], list[CorrelationEdge]]]:
    """Group edges into connected components; return (sorted member IPs, edges) per component."""
    sets = _UnionFind()
    for edge in edges:
        sets.union(edge.ip_a, edge.ip_b)

    members: dict[str, set[str]] = {}
    component_edges: dict[str, list[CorrelationEdge]] = {}
    for edge in edges:
        root = sets.find(edge.ip_a)
        members.setdefault(root, set()).update((edge.ip_a, edge.ip_b))
        component_edges.setdefault(root, []).append(edge)
    components = [
        (tuple(sorted(members[root], key=ip_sort_key)), component_edges[root]) for root in members
    ]
    components.sort(key=lambda component: [ip_sort_key(ip) for ip in component[0]])
    return components


def _maximum_spanning_tree(edges: list[CorrelationEdge]) -> list[CorrelationEdge]:
    """Kruskal on edges sorted by (-score, ip_a, ip_b): the strongest links that connect every member."""
    sets = _UnionFind()
    return [
        edge
        for edge in sorted(edges, key=lambda e: (-e.score, _edge_order(e)))
        if sets.union(edge.ip_a, edge.ip_b)
    ]


def _build_campaign(
    target: str, members: tuple[str, ...], edges: list[CorrelationEdge],
    finding_by_id: dict[str, Finding], config: CorrelationConfig,
) -> Campaign:
    tree = _maximum_spanning_tree(edges)
    confidence = min(edge.score for edge in tree)
    weakest = next(edge for edge in tree if edge.score == confidence)
    finding_ids = {fid for edge in edges for fid in (edge.finding_id_a, edge.finding_id_b)}
    findings = sorted((finding_by_id[fid] for fid in finding_ids),
                      key=lambda finding: (finding.timestamp, finding.finding_id))
    evidence_names = ", ".join(item.evidence_type.value for item in weakest.evidence)
    reason = (
        f"Weakest link needed to connect all {len(members)} actors: {weakest.ip_a} <-> {weakest.ip_b} "
        f"scored {confidence} ({evidence_names}). This measures the correlation evidence, "
        f"not the probability that the actors are the same attacker."
    )
    id_input = target + "\x1f" + ",".join(members)
    return Campaign(
        campaign_id=_CAMPAIGN_ID_PREFIX + sha256_hex(id_input.encode("utf-8"))[:_CAMPAIGN_ID_HEX_LENGTH],
        target=target,
        actor_ips=members,
        finding_ids=tuple(finding.finding_id for finding in findings),
        confidence_score=confidence,
        confidence_level=classify_level(confidence, config.confidence_levels),
        confidence_reason=reason,
        edges=tuple(sorted(edges, key=_edge_order)),
        spanning_edges=tuple(sorted(tree, key=_edge_order)),
        first_seen=min(finding.first_seen for finding in findings),
        last_seen=max(finding.last_seen for finding in findings),
        formed_at=max(edge.detected_at for edge in tree),
    )


def _edge_order(edge: CorrelationEdge) -> tuple[tuple[int, int], tuple[int, int]]:
    return ip_sort_key(edge.ip_a), ip_sort_key(edge.ip_b)


def _iso(moment: datetime) -> str:
    return moment.strftime("%Y-%m-%dT%H:%M:%SZ")
