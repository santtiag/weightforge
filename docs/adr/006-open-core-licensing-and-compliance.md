# ADR-006: Open-Core Licensing Boundary and Compliance-by-Design

- **Status**: Accepted
- **Date**: 2026-12-11

## Context

WeightForge must earn deep community trust as neutral open-weight infrastructure while supporting a sustainable business model for enterprise deployments.

## Decision

1. License **everything outside `enterprise/`** under **Apache-2.0**: formal schemas, signing protocol, CLI, Python/TS SDKs, federated Registry, community Mirror Node + PoA, basic license parser, and base Web Dashboard.
2. Place commercial enterprise features strictly in `enterprise/` under a separate commercial license: SSO (OIDC/SAML/SCIM), RBAC & model approval workflows (OPA/CEL), immutable audit logs, private air-gapped mirror fleet sync, and automated EU AI Act Art. 53 compliance dossiers / signed ML-BOMs.
3. Treat license restrictions, unsafe weight format detection (`unsafe_pickle` vs `safe_tensor_format`), and EU AI Act metadata as first-class fields in `manifest.v1.schema.json`.
4. Support legal/safety takedowns via transparent, signed hash **Denylists** (`application/vnd.weightforge.denylist.v1+json`) subscribed to independently by federated operators.

## Consequences

- **Positive**: Zero vendor lock-in on the protocol or CLI drives developer adoption; enterprises pay for governance, air-gapped distribution, auditability, and regulatory workflows.
- **Trade-off**: Strict discipline required to keep `crates/` free of proprietary dependencies.
