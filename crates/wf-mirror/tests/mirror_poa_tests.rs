use std::sync::Arc;
use tokio::net::TcpListener;
use wf_crypto::{SigningKeypair, compute_poa_proof};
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
        region: "eu-central".to_string(),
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
async fn poa_three_mirror_simulation_ranks_fast_above_slow_and_suspends_corrupt() {
    let dir = tempfile::tempdir().unwrap();
    let payload: Vec<u8> = (0..65_536u32).map(|i| (i % 251) as u8).collect();
    let blob_src = dir.path().join("shard.safetensors");
    std::fs::write(&blob_src, &payload).unwrap();

    let store_fast = LocalStore::open(dir.path().join("m_fast")).await.unwrap();
    let store_slow = LocalStore::open(dir.path().join("m_slow")).await.unwrap();
    let store_corrupt = LocalStore::open(dir.path().join("m_corrupt"))
        .await
        .unwrap();

    let (digests, size, _) = store_fast.ingest_local_file(&blob_src).await.unwrap();
    let _ = store_slow.ingest_local_file(&blob_src).await.unwrap();
    let _ = store_corrupt.ingest_local_file(&blob_src).await.unwrap();

    let fast_url = spawn_mirror("honest-fast", store_fast, 0, false).await;
    let slow_url = spawn_mirror("honest-slow", store_slow, 180, false).await;
    let corrupt_url = spawn_mirror("corrupt-evil", store_corrupt, 0, true).await;

    let verifier = PoaVerifier::new();
    let mut fast_score = MirrorScore::default();
    let mut slow_score = MirrorScore::default();
    let mut corrupt_score = MirrorScore::default();

    for _ in 0..3 {
        let challenge = verifier.issue_challenge(&digests.blake3, size, 1024);
        let start = challenge.byte_offset as usize;
        let end = start + challenge.byte_length as usize;
        let expected_proof = compute_poa_proof(&payload[start..end], &challenge.nonce_hex);

        let r_fast = verifier
            .challenge_mirror(&fast_url, &challenge, &expected_proof, 1000)
            .await;
        let r_slow = verifier
            .challenge_mirror(&slow_url, &challenge, &expected_proof, 1000)
            .await;
        let r_corrupt = verifier
            .challenge_mirror(&corrupt_url, &challenge, &expected_proof, 1000)
            .await;

        assert!(matches!(r_fast, PoaOutcome::Passed { .. }));
        assert!(matches!(r_slow, PoaOutcome::Passed { .. }));
        assert_eq!(r_corrupt, PoaOutcome::FailedProof);

        PoaVerifier::update_score(&mut fast_score, &r_fast, 50);
        PoaVerifier::update_score(&mut slow_score, &r_slow, 50);
        PoaVerifier::update_score(&mut corrupt_score, &r_corrupt, 50);
    }

    assert_eq!(corrupt_score.status, MirrorStatus::Suspended);
    assert_eq!(corrupt_score.poa_score, 0.0);
    assert_eq!(fast_score.status, MirrorStatus::Healthy);
    assert!(
        fast_score.poa_score > slow_score.poa_score,
        "fast mirror ({}) must outrank slow mirror ({})",
        fast_score.poa_score,
        slow_score.poa_score
    );
}
