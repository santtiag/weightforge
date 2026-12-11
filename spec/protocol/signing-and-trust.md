# WeightForge Signing, Identity, and Trust Protocol (`wf-sig/v1`)

Status: **Normative (Stage 0 Foundation)**

## 1. Canonicalization (RFC 8785 JCS)

Before computing any content digest or signature, every WeightForge JSON document (`ModelManifest`, `SourceBundle`, `Attestation`, `NamespaceTrustDoc`, `Denylist`) MUST be serialized using **RFC 8785 (JSON Canonicalization Scheme — JCS)**:

- UTF-8 encoded, no BOM, no insignificant whitespace.
- Object keys sorted lexicographically by **UTF-16 code units** (RFC 8785 §3.2.3).
- Numbers formatted per ES6/JCS (`-0.0` normalized to `0`; `NaN` and `Infinity` forbidden).
- Strings escaped per RFC 8785 §3.2.2.2 (`\"`, `\\`, `\b`, `\f`, `\n`, `\r`, `\t`, lowercase `\u00xx` for U+0000..U+001F).

## 2. Content Addressing & Digests

- **`manifest_digest`**: `blake3:<64-lowercase-hex>` computed over `JCS(ModelManifest)`.
- **Artifact dual hashing**: Every artifact in `ModelManifest.artifacts[]` MUST carry both:
  - `blake3`: 64-char lowercase hex (primary high-speed integrity digest)
  - `sha256`: 64-char lowercase hex (ecosystem interoperability with Hugging Face LFS, OCI, Ollama, compliance tooling)
- **Streaming chunk verification**: Artifacts SHOULD include `blake3_bao_root` with `bao_chunk_group_log` (default `6` => 64 KiB chunk groups) so clients can detect and ban tampered sources immediately mid-download.

## 3. Envelope & Signature Format (DSSE v1)

WeightForge wraps canonicalized JSON payloads in a **Dead Simple Signing Envelope (DSSE v1)** to prevent cross-protocol replay / type confusion attacks and natively support multi-signatures:

```text
PAE(payloadType, payload) =
  "DSSEv1 " + len(payloadType) + " " + payloadType + " " + len(payload) + " " + payload
```

Where `len(...)` is the ASCII decimal byte length of the UTF-8 string or raw payload bytes.

Allowed `payloadType` values:
- `application/vnd.weightforge.manifest.v1+json`
- `application/vnd.weightforge.sources.v1+json`
- `application/vnd.weightforge.attestation.v1+json`
- `application/vnd.weightforge.namespace-trust.v1+json`
- `application/vnd.weightforge.denylist.v1+json`

In the DSSE JSON object:
- `payload` is standard Base64 of `JCS(document)`.
- `signatures[]` contains one or more `{ "keyid", "sig", "cert_chain_pem"? }` objects where `sig` is standard Base64 of the raw signature bytes over `PAE(payloadType, payload_bytes)`.

## 4. Algorithms & Key Identifiers

- **Primary (Mandatory)**: **Ed25519 (RFC 8032)** — 32-byte public keys, deterministic 64-byte signatures.
- **Secondary (Sigstore OIDC Extension)**: **ECDSA P-256 (SHA-256)** for short-lived Fulcio OIDC certificates (`cert_chain_pem` populated).
- **Key ID (`keyid`)**:
  - `wfkey:ed25519:<32-lowercase-hex>` where the 32 hex chars are the first 16 bytes (128 bits) of `BLAKE3(raw_32_byte_verifying_key)`.
  - `wfkey:ecdsa-p256:<32-lowercase-hex>` where the 32 hex chars are the first 16 bytes of `BLAKE3(spki_der_bytes)`.

## 5. Key Lifecycle (TUF-lite `NamespaceTrustDoc`)

Each namespace maintains a signed `NamespaceTrustDoc`:
- `root_keys[]`: Offline/hardware root keys authorized to sign `NamespaceTrustDoc` updates.
- `publisher_keys[]`: Delegated keys authorized to sign `ModelManifest` releases within `[not_before, not_after]`.
- `revoked_key_ids[]`: Explicitly revoked keys; verification MUST fail closed if a signature's `keyid` is revoked.
- Monotonically increasing `version` prevents rollback attacks.

## 6. Transparency Log & Anti-Equivocation

Registries append every published manifest digest and `NamespaceTrustDoc` update to an append-only Merkle Transparency Log (`GET /v1/federation/checkpoint`, `GET /v1/federation/log`). Federated peers cross-verify signed checkpoints to detect split-view attacks.

## 7. Signed Hash Denylist

To support legal/safety takedowns (e.g. CSAM or verified malware) without silent centralized censorship, denylist entries are published as signed `application/vnd.weightforge.denylist.v1+json` documents referencing explicit `manifest_digest` or artifact `blake3` hashes and structured reason codes. Federated operators choose which denylist authorities they subscribe to.

## 8. Three-Tier Trust Evaluation

Clients MUST explicitly evaluate and display trust state:
1. **`VERIFIED_PUBLISHER`**: Valid DSSE signature from an active, non-revoked key in the namespace's `NamespaceTrustDoc` (or verified Sigstore OIDC identity matching the upstream org).
2. **`COMMUNITY_ARCHIVE (N/M WITNESSES)`**: At least `N` independent trusted archivists have signed `archivist_witness` attestations confirming identical upstream `revision` and artifact digests.
3. **`UNVERIFIED`**: Rejected by default; requires explicit `--allow-unverified` opt-in (forbidden under enterprise policy mode).
