# ThreatLens

SOC Detection Engine & Actor-Centric Investigation Platform.

ThreatLens reads raw Nginx access logs and Linux `auth.log`, matches them against YAML detection rules, groups activity by source IP, scores each actor, correlates actors into campaigns, and exports every result with traceable evidence to JSON. A static React dashboard (later phase) visualises that JSON.

All data is synthetic and generated for this project.

**Status:** work in progress (Phase 1, core detection engine). The full README arrives in Phase 4.

- Project brief: [docs/PROJECT_BRIEF.md](docs/PROJECT_BRIEF.md)
- Design and decisions: [docs/design/2026-12-01-threatlens-v1-design.md](docs/design/2026-12-01-threatlens-v1-design.md)
