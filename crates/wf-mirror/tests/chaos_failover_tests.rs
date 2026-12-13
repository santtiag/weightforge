use futures::future::join_all;
use std::sync::Arc;
use tokio::net::TcpListener;
use wf_crypto::{SigningKeypair, blake3_hex, compute_poa_proof};
use wf_mirror::{
    MirrorNodeState, MirrorScore, MirrorStatus, PoaOutcome, PoaVerifier, build_mirror_router,
};
use wf_storage::LocalStore;

async fn spawn_mirror(
    mirror_id: &str,
    store: LocalStore,
    delay_ms: u64,
    corrupt_poa: bool,
) -> String {
    let app = build_mirror_router(MirrorNodeState {
        mirror_id: mirror_id.to_string(),
        region: "us-east".to_string(),
        is_private: false,
        store,
        signing_key: Arc::new(SigningKeypair::generate().unwrap()),
        artificial_delay_ms: delay_ms,
        corrupt_poa,
    });
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    format!("http://{addr}")
}

#[tokio::test]
async fn mirror_chaos_concurrent_poa_and_cas_failover_with_metrics() {
    let dir = tempfile::tempdir().unwrap();
    let payload: Vec<u8> = (0..131_072u32).map(|i| ((i * 31) % 251) as u8).collect();
    let expected_blake3 = blake3_hex(&payload);
    let blob_src = dir.path().join("weights.safetensors");
    std::fs::write(&blob_src, &payload).unwrap();

    let store_corrupt = LocalStore::open(dir.path().join("m_corrupt"))
        .await
        .unwrap();
    let store_slow = LocalStore::open(dir.path().join("m_slow")).await.unwrap();
    let store_fast = LocalStore::open(dir.path().join("m_fast")).await.unwrap();

    let (digests, size, _) = store_fast.ingest_local_file(&blob_src).await.unwrap();
    let _ = store_slow.ingest_local_file(&blob_src).await.unwrap();
    let _ = store_corrupt.ingest_local_file(&blob_src).await.unwrap();

    let corrupt_url = spawn_mirror("chaos-corrupt", store_corrupt, 0, true).await;
    let slow_url = spawn_mirror("chaos-slow", store_slow, 60, false).await;
    let fast_url = spawn_mirror("chaos-fast", store_fast, 0, false).await;

    // 1. Concurrent PoA verification rounds across all 3 mirrors
    let verifier = PoaVerifier::new();
    let mut corrupt_score = MirrorScore::default();
    let mut slow_score = MirrorScore::default();
    let mut fast_score = MirrorScore::default();

    for _ in 0..3 {
        let ch = verifier.issue_challenge(&digests.blake3, size, 2048);
        let start = ch.byte_offset as usize;
        let end = start + ch.byte_length as usize;
        let expected_proof = compute_poa_proof(&payload[start..end], &ch.nonce_hex);

        let (r_corrupt, r_slow, r_fast) = tokio::join!(
            verifier.challenge_mirror(&corrupt_url, &ch, &expected_proof, 1000),
            verifier.challenge_mirror(&slow_url, &ch, &expected_proof, 1000),
            verifier.challenge_mirror(&fast_url, &ch, &expected_proof, 1000),
        );
        PoaVerifier::update_score(&mut corrupt_score, &r_corrupt, 20);
        PoaVerifier::update_score(&mut slow_score, &r_slow, 20);
        PoaVerifier::update_score(&mut fast_score, &r_fast, 20);
        assert_eq!(r_corrupt, PoaOutcome::FailedProof);
        assert!(matches!(r_fast, PoaOutcome::Passed { .. }));
    }

    assert_eq!(corrupt_score.status, MirrorStatus::Suspended);
    assert_eq!(fast_score.status, MirrorStatus::Healthy);
    assert!(fast_score.poa_score > slow_score.poa_score);

    // 2. 20 concurrent CAS downloads (10 full + 10 partial Range) against the #1 ranked mirror
    let http = reqwest::Client::new();
    let prefix = &digests.blake3[..2];
    let blob_url = format!("{fast_url}/v1/cas/blake3/{prefix}/{}", digests.blake3);

    let mut futs = Vec::with_capacity(20);
    for i in 0..20usize {
        let client = http.clone();
        let url = blob_url.clone();
        let is_range = i % 2 == 1;
        futs.push(async move {
            if is_range {
                let resp = client
                    .get(url)
                    .header(reqwest::header::RANGE, "bytes=0-1023")
                    .send()
                    .await
                    .unwrap();
                assert_eq!(resp.status().as_u16(), 206);
                let bytes = resp.bytes().await.unwrap();
                assert_eq!(bytes.len(), 1024);
                (true, bytes.to_vec())
            } else {
                let resp = client.get(url).send().await.unwrap();
                assert_eq!(resp.status().as_u16(), 200);
                let bytes = resp.bytes().await.unwrap();
                (false, bytes.to_vec())
            }
        });
    }
    let results = join_all(futs).await;
    for (is_range, bytes) in results {
        if is_range {
            assert_eq!(bytes.as_slice(), &payload[..1024]);
        } else {
            assert_eq!(blake3_hex(&bytes), expected_blake3);
        }
    }

    // 3. Verify Prometheus /metrics on the healthy mirror reports exact byte & PoA totals
    let expected_bytes: u64 = 10 * (payload.len() as u64) + 10 * 1024;
    let metrics = http
        .get(format!("{fast_url}/metrics"))
        .send()
        .await
        .unwrap()
        .text()
        .await
        .unwrap();
    assert!(metrics.contains("weightforge_mirror_poa_challenges_total{outcome=\"ok\"} 3"));
    assert!(metrics.contains("weightforge_mirror_cas_requests_total{range=\"full\"} 10"));
    assert!(metrics.contains("weightforge_mirror_cas_requests_total{range=\"partial\"} 10"));
    assert!(metrics.contains(&format!(
        "weightforge_mirror_cas_bytes_served_total {expected_bytes}"
    )));
}
