/**
 * RFC 8785 (JSON Canonicalization Scheme - JCS) serializer.
 * JavaScript strings are UTF-16 sequences, so default lexicographic code-unit
 * comparison natively matches RFC 8785 Section 3.2.3.
 */

function compareUtf16(a: string, b: string): number {
  const len = Math.min(a.length, b.length);
  for (let i = 0; i < len; i++) {
    const diff = a.charCodeAt(i) - b.charCodeAt(i);
    if (diff !== 0) return diff;
  }
  return a.length - b.length;
}

export function canonicalJcsString(value: unknown): string {
  if (value === null) return "null";
  if (typeof value === "boolean") return value ? "true" : "false";
  if (typeof value === "number") {
    if (!Number.isFinite(value)) {
      throw new Error("Non-finite numbers are forbidden in RFC 8785 JCS");
    }
    if (Object.is(value, -0) || value === 0) return "0";
    return JSON.stringify(value);
  }
  if (typeof value === "string") {
    return JSON.stringify(value);
  }
  if (Array.isArray(value)) {
    return "[" + value.map((item) => canonicalJcsString(item)).join(",") + "]";
  }
  if (typeof value === "object") {
    const obj = value as Record<string, unknown>;
    const keys = Object.keys(obj)
      .filter((k) => obj[k] !== undefined)
      .sort(compareUtf16);
    const parts = keys.map(
      (k) => `${JSON.stringify(k)}:${canonicalJcsString(obj[k])}`,
    );
    return "{" + parts.join(",") + "}";
  }
  throw new Error(`Unsupported value type for JCS: ${typeof value}`);
}

export function canonicalJcsBytes(value: unknown): Buffer {
  return Buffer.from(canonicalJcsString(value), "utf8");
}
