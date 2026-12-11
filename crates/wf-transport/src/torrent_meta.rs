//! Minimal, deterministic BEP-3 BitTorrent v1 bencode & infohash generator.
//!
//! Enables `weightforge init --torrent` and hermetic tests to create standard `.torrent` files
//! and `magnet:?xt=urn:btih:<sha1>` URIs with BEP 19 WebSeeds.

use sha1::{Digest as _, Sha1};
use std::collections::BTreeMap;
use std::path::PathBuf;

#[derive(Debug, Clone)]
pub struct TorrentFileEntry {
    pub relative_path: String,
    pub local_path: PathBuf,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TorrentMeta {
    pub infohash_v1: String,
    pub magnet_uri: String,
    pub torrent_bytes: Vec<u8>,
}

enum Bencode {
    Int(i64),
    Bytes(Vec<u8>),
    List(Vec<Bencode>),
    Dict(BTreeMap<Vec<u8>, Bencode>),
}

impl Bencode {
    fn encode(&self, out: &mut Vec<u8>) {
        match self {
            Bencode::Int(i) => {
                out.push(b'i');
                out.extend_from_slice(i.to_string().as_bytes());
                out.push(b'e');
            }
            Bencode::Bytes(b) => {
                out.extend_from_slice(b.len().to_string().as_bytes());
                out.push(b':');
                out.extend_from_slice(b);
            }
            Bencode::List(items) => {
                out.push(b'l');
                for item in items {
                    item.encode(out);
                }
                out.push(b'e');
            }
            Bencode::Dict(map) => {
                out.push(b'd');
                for (k, v) in map {
                    out.extend_from_slice(k.len().to_string().as_bytes());
                    out.push(b':');
                    out.extend_from_slice(k);
                    v.encode(out);
                }
                out.push(b'e');
            }
        }
    }
}

/// Builds a valid BEP-3 v1 `.torrent` (multi-file mode) with optional trackers and BEP 19 `url-list` webseeds.
pub fn create_torrent_v1(
    name: &str,
    files: &[TorrentFileEntry],
    piece_length: usize,
    trackers: &[String],
    webseeds: &[String],
) -> Result<TorrentMeta, std::io::Error> {
    let mut all_bytes = Vec::new();
    let mut bencode_files = Vec::with_capacity(files.len());

    for entry in files {
        let data = std::fs::read(&entry.local_path)?;
        let len = data.len() as i64;
        all_bytes.extend_from_slice(&data);

        let path_parts = entry
            .relative_path
            .split('/')
            .map(|seg| Bencode::Bytes(seg.as_bytes().to_vec()))
            .collect();

        let mut fdict = BTreeMap::new();
        fdict.insert(b"length".to_vec(), Bencode::Int(len));
        fdict.insert(b"path".to_vec(), Bencode::List(path_parts));
        bencode_files.push(Bencode::Dict(fdict));
    }

    let piece_len = piece_length.max(16 * 1024);
    let mut pieces = Vec::new();
    for chunk in all_bytes.chunks(piece_len) {
        let digest = Sha1::digest(chunk);
        pieces.extend_from_slice(&digest);
    }

    let mut info = BTreeMap::new();
    info.insert(b"files".to_vec(), Bencode::List(bencode_files));
    info.insert(b"name".to_vec(), Bencode::Bytes(name.as_bytes().to_vec()));
    info.insert(b"piece length".to_vec(), Bencode::Int(piece_len as i64));
    info.insert(b"pieces".to_vec(), Bencode::Bytes(pieces));

    let info_val = Bencode::Dict(info);
    let mut info_encoded = Vec::new();
    info_val.encode(&mut info_encoded);
    let infohash_v1 = hex::encode(Sha1::digest(&info_encoded));

    let mut root = BTreeMap::new();
    if let Some(first_tracker) = trackers.first() {
        root.insert(
            b"announce".to_vec(),
            Bencode::Bytes(first_tracker.as_bytes().to_vec()),
        );
    }
    if !trackers.is_empty() {
        let tiers = trackers
            .iter()
            .map(|t| Bencode::List(vec![Bencode::Bytes(t.as_bytes().to_vec())]))
            .collect();
        root.insert(b"announce-list".to_vec(), Bencode::List(tiers));
    }
    if !webseeds.is_empty() {
        let urls = webseeds
            .iter()
            .map(|u| Bencode::Bytes(u.as_bytes().to_vec()))
            .collect();
        root.insert(b"url-list".to_vec(), Bencode::List(urls));
    }
    root.insert(b"info".to_vec(), info_val);

    let mut torrent_bytes = Vec::new();
    Bencode::Dict(root).encode(&mut torrent_bytes);

    let mut magnet_uri = format!("magnet:?xt=urn:btih:{infohash_v1}&dn={name}");
    for tracker in trackers {
        magnet_uri.push_str("&tr=");
        magnet_uri.push_str(tracker);
    }
    for ws in webseeds {
        magnet_uri.push_str("&ws=");
        magnet_uri.push_str(ws);
    }

    Ok(TorrentMeta {
        infohash_v1,
        magnet_uri,
        torrent_bytes,
    })
}
