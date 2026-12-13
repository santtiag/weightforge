//! Deterministic adversarial / fuzz-style hardening tests (1,000+ mutated cases).
//! Asserts 0 panics and strict fail-closed rejection on malicious inputs.

use serde_json::{Map, Value};
use wf_schema::jcs;
use wf_schema::manifest::validate_artifact_path;

struct XorShift64(u64);
impl XorShift64 {
    fn next(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        self.0 = x;
        x
    }
}

#[test]
fn adversarial_artifact_paths_never_panic_and_reject_traversal() {
    let known_bad = [
        "",
        "/",
        "/etc/passwd",
        "../secret",
        "a/../../b",
        "a/./b",
        "a//b",
        "weights\\evil.bin",
        "model\0.safetensors",
        "model\n.safetensors",
        "model\x1f.safetensors",
        "dir/",
        "..",
        ".",
    ];
    for bad in known_bad {
        assert!(
            validate_artifact_path(bad).is_err(),
            "malicious path '{bad:?}' must be rejected"
        );
    }

    // 1,000 deterministic fuzzed paths (including control chars, unicode, slashes, >512 len)
    let mut rng = XorShift64(0xDEAD_BEEF_CAFE_BABE);
    for _ in 0..1000 {
        let len = (rng.next() % 600) as usize;
        let mut s = String::with_capacity(len);
        for _ in 0..len {
            let b = (rng.next() % 128) as u8;
            s.push(b as char);
        }
        // Must NEVER panic; if accepted, verify strict safety postconditions
        if validate_artifact_path(&s).is_ok() {
            assert!(!s.is_empty() && s.len() <= 512);
            assert!(!s.starts_with('/') && !s.ends_with('/'));
            assert!(!s.contains('\\'));
            assert!(
                !s.split('/')
                    .any(|seg| seg.is_empty() || seg == "." || seg == "..")
            );
        }
    }
}

#[test]
fn adversarial_jcs_determinism_across_500_randomized_unicode_objects() {
    let mut rng = XorShift64(0x1234_5678_9ABC_DEF0);
    let alphabet = [
        "a",
        "z",
        "1",
        "\r",
        "\n",
        "€",
        "\u{1F600}",
        "\u{FB33}",
        "key_α",
        "key_β",
        "\"quote\"",
        "\\slash",
    ];

    for _ in 0..500 {
        let mut map_a = Map::new();
        let mut map_b = Map::new();
        let count = 2 + (rng.next() % 8) as usize;
        let mut pairs = Vec::with_capacity(count);
        for i in 0..count {
            let k = format!("{}_{i}", alphabet[(rng.next() as usize) % alphabet.len()]);
            let v = Value::from((rng.next() % 1000) as i64);
            pairs.push((k, v));
        }
        for (k, v) in &pairs {
            map_a.insert(k.clone(), v.clone());
        }
        for (k, v) in pairs.iter().rev() {
            map_b.insert(k.clone(), v.clone());
        }
        let ca = jcs::to_canonical_bytes(&Value::Object(map_a)).expect("jcs a");
        let cb = jcs::to_canonical_bytes(&Value::Object(map_b)).expect("jcs b");
        assert_eq!(ca, cb, "JCS must be order-independent");
    }
}
