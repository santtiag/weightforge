# WeightForge SRE Operations & Incident Runbooks

Production deployment guide, observability SLOs, and incident response runbooks for operating `weightforge-registry` and `weightforge-mirror`.

---

## 1. Production Deployment Topology

- **Registry (`weightforge-registry`)**: Stateless Axum HTTP service backed by **PostgreSQL 17** (`DATABASE_URL=postgres://...`), optional IPFS Kubo metadata pinning (`WEIGHTFORGE_IPFS_API`), persistent Ed25519 node checkpoint key (`WEIGHTFORGE_NODE_KEY`), and structured JSON logging (`WEIGHTFORGE_LOG_FORMAT=json`).
- **Mirror Nodes (`weightforge-mirror`)**: Regional or private VPC CAS nodes (`--private` for enterprise-only mirrors) serving HTTP Range blobs and answering O(1) seek Proof-of-Availability challenges.
- **Containers**: Build production images using [deploy/Dockerfile.registry](../../deploy/Dockerfile.registry) and [deploy/Dockerfile.mirror](../../deploy/Dockerfile.mirror).

---

## 2. Observability & SLOs

Both `weightforge-registry` (`:8080/metrics`) and `weightforge-mirror` (`:8790/metrics`) expose Prometheus 0.0.4 metrics. Ready-to-import configs live in `deploy/observability/`:
- [prometheus.yml](../../deploy/observability/prometheus.yml)
- [alerts.yml](../../deploy/observability/alerts.yml)
- [grafana-dashboard.json](../../deploy/observability/grafana-dashboard.json)

### Target SLOs
| Service | Metric | Target SLO | Alert Rule |
| :--- | :--- | :--- | :--- |
| Registry API | Availability (non-5xx) | **99.9%** (30d) | `RegistryHighErrorRate` (>1% 5xx / 5m) |
| Registry API | Latency p99 | **< 500 ms** | `RegistryP99LatencyBreach` |
| Mirror Fleet | PoA Challenge Success | **> 99.5%** | `MirrorPoaFailureSpike` (>3 failures / 10m) |
| Trust & Safety | Denylist Enforcement | **100% HTTP 451** | `RegistryDenylistSpike` |

---

## 3. Incident Response Runbooks

### Runbook 1: Upstream Hub Outage (Hugging Face / ModelScope Down)
- **Symptoms**: Client pulls log upstream HTTP 5xx/timeouts; `SourceScoreboard` demotes failing upstream source.
- **Verification**: Check `weightforge-mirror` health (`/v1/mirror/health`) and `weightforge_mirror_cas_bytes_served_total` in Grafana.
- **Action**:
  1. Confirm private/community mirrors hold required releases (`GET /v1/mirrors` and `GET /v1/sources/{digest}`).
  2. For Python ML fleets using `patch_huggingface()`, ensure `fallback_to_hf=False` so jobs stay pinned to verified internal mirrors without hanging on upstream timeouts.
  3. No client config change required—`wf-transport` automatically fails over to healthy mirrors, S3, IPFS, and BitTorrent.

### Runbook 2: Compromised Publisher Signing Key
- **Symptoms**: Unauthorized release reported or publisher key leak disclosed.
- **Action**:
  1. Publisher signs a new `NamespaceTrustDocV1` (`version = prev + 1`) using an offline **root key**, adding the compromised `key_id` to `revoked_key_ids` and issuing a fresh `publisher_key`.
  2. Push via `PUT /v1/namespaces/{namespace}/trust` (Registry enforces strictly monotonic version + root-key signature).
  3. Trigger federation sync across peer registries (`sync_from_peer`) so all nodes reject future releases from the revoked key.
  4. If malicious releases were already published, execute **Runbook 3**.

### Runbook 3: Malicious or Illegal Model Detected (Emergency Denylist HTTP 451)
- **Symptoms**: Security alert, `unsafe_pickle` payload exploit, malware, or legal takedown order.
- **Action**:
  1. Add the offending `manifest_digest` (and/or artifact `blake3` digest) to a new `DenylistV1` (`version = prev + 1`) with `reason_code` (`Malware`, `CourtOrder`, etc.).
  2. Sign with the trust-safety Ed25519 key and submit `PUT /v1/denylist`.
  3. Verify `POST /v1/models/{ns}/{name}/releases` returns **HTTP 451** and `weightforge_registry_denylist_blocks_total` increments.
  4. In Enterprise deployments, `wf-enterprise` policy evaluation immediately blocks pulls/approvals matching the denylist and logs an immutable BLAKE3 hash-chained audit entry.

### Runbook 4: Mirror PoA Failure / Silent Disk Bit-Rot Quarantine
- **Symptoms**: `MirrorPoaFailureSpike` alert fires; `PoaVerifier` marks mirror `suspended` (`poa_score = 0.0`).
- **Action**:
  1. Inspect mirror host storage health (SMART/ZFS/NVMe errors) and run `weightforge verify` against local CAS blobs.
  2. Quarantine corrupt blobs and re-replicate verified weights from a healthy peer (`replicate_from_registry`).
  3. Once 3 consecutive PoA rounds pass, the mirror automatically recovers to `healthy` status in `GET /v1/mirrors`.

### Runbook 5: Air-Gapped Fleet Emergency Model Update
- **Symptoms**: Critical model patch or compliance update needed inside a disconnected VPC/enclave.
- **Action**:
  1. On the connected staging node, compute minimal blob transfer set using `wf_enterprise::compute_airgap_delta` (deduplicating blobs already present in the enclave).
  2. Export verified offline bundle: `weightforge bundle export <ref> --out patch.wf.tar`.
  3. Transfer media across the air gap and import: `weightforge bundle import patch.wf.tar` (verifies Ed25519 signatures and dual BLAKE3+SHA-256 digests completely offline).
