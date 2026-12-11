import { createPublicKey, verify } from "node:crypto";

export const PAYLOAD_TYPE_MANIFEST =
  "application/vnd.weightforge.manifest.v1+json";
export const PAYLOAD_TYPE_SOURCES =
  "application/vnd.weightforge.sources.v1+json";
export const PAYLOAD_TYPE_ATTESTATION =
  "application/vnd.weightforge.attestation.v1+json";
export const PAYLOAD_TYPE_NAMESPACE_TRUST =
  "application/vnd.weightforge.namespace-trust.v1+json";

export interface DsseSignature {
  keyid: string;
  sig: string;
  cert_chain_pem?: string | null;
}

export interface DsseEnvelopeV1 {
  payloadType: string;
  payload: string;
  signatures: DsseSignature[];
}

export interface TrustedEd25519Key {
  keyId: string;
  publicKeyB64: string;
}

// ASN.1 SPKI DER prefix for raw 32-byte Ed25519 public keys (RFC 8410)
const ED25519_SPKI_PREFIX = Buffer.from("302a300506032b6570032100", "hex");

/**
 * DSSE v1 Pre-Authentication Encoding (PAE):
 * `"DSSEv1 " + len(payloadType) + " " + payloadType + " " + len(payload) + " " + payload`
 */
export function dssePae(payloadType: string, payload: Uint8Array): Buffer {
  const ptBytes = Buffer.from(payloadType, "utf8");
  const header = Buffer.from(
    `DSSEv1 ${ptBytes.length} ${payloadType} ${payload.length} `,
    "utf8",
  );
  return Buffer.concat([header, Buffer.from(payload)]);
}

/**
 * Verifies a DSSE v1 envelope against `expectedPayloadType` and trusted Ed25519 keys.
 * Returns the list of verified `keyid`s or throws if verification fails.
 */
export function verifyDsseEd25519(
  envelope: DsseEnvelopeV1,
  expectedPayloadType: string,
  trustedKeys: TrustedEd25519Key[],
): string[] {
  if (envelope.payloadType !== expectedPayloadType) {
    throw new Error(
      `payloadType mismatch: expected '${expectedPayloadType}', got '${envelope.payloadType}'`,
    );
  }
  if (!envelope.signatures || envelope.signatures.length === 0) {
    throw new Error("DSSE envelope contains no signatures");
  }

  const payloadBytes = Buffer.from(envelope.payload.trim(), "base64");
  const signingInput = dssePae(envelope.payloadType, payloadBytes);
  const verified: string[] = [];

  for (const sigEntry of envelope.signatures) {
    const trusted = trustedKeys.find((k) => k.keyId === sigEntry.keyid);
    if (!trusted) continue;

    const rawPub = Buffer.from(trusted.publicKeyB64.trim(), "base64");
    if (rawPub.length !== 32) {
      throw new Error(`Invalid Ed25519 public key length: ${rawPub.length}`);
    }
    const spkiDer = Buffer.concat([ED25519_SPKI_PREFIX, rawPub]);
    const keyObj = createPublicKey({
      key: spkiDer,
      format: "der",
      type: "spki",
    });

    const sigBytes = Buffer.from(sigEntry.sig.trim(), "base64");
    if (sigBytes.length !== 64) continue;

    if (verify(null, signingInput, keyObj, sigBytes)) {
      if (!verified.includes(sigEntry.keyid)) {
        verified.push(sigEntry.keyid);
      }
    }
  }

  if (verified.length === 0) {
    throw new Error("DSSE signature verification failed against trusted keys");
  }
  return verified;
}
