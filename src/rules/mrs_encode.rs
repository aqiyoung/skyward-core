//! MRS v1 (Meta Rule Set) encoding, the inverse of `mrs.rs` and
//! wire-compatible with mihomo's `rules/provider/mrs_writer.go`:
//! the file is a single zstd stream holding the magic `MRS\x01`, a
//! behavior byte (0 domain, 1 ipcidr), an entry count and a reserved
//! extra block, then the behavior payload.
//!
//! Two deliberate limits, both documented where they bite:
//! - The zstd stream is written with **raw (stored) blocks only** — no
//!   FSE/Huffman compression. The kernel has a pure-Rust zstd *decoder*
//!   (ruzstd) and the Android cross build has no C toolchain, so a real
//!   compressor is out of reach; a raw-block frame is still a valid zstd
//!   stream (RFC 8878 §3.1.1.3.2) that mihomo and this kernel's decoder
//!   read fine, just larger than a compressed one.
//! - Classical rule sets (lines with a `,` action) have no MRS form and
//!   are rejected by the caller, as in mihomo.
//!
//! The domain encoder takes raw text lines, not parsed entries: the
//! line's own prefix carries the match mode (bare and `+.` are suffix,
//! `.` is subdomains-only, `*.` is wildcard), and the parsed `Entry`
//! type has already dropped that distinction. A suffix line is stored
//! as two trie keys (exact + subdomains-only), as mihomo's compiler
//! does — see `domain_keys`.

use std::collections::{BTreeMap, VecDeque};
use std::io;
use std::net::IpAddr;

use super::provider::Behavior;

fn invalid(message: String) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message)
}

/// Encode domain lines as an MRS file (behavior 0). Lines are the raw
/// keys from the classifier: bare domains, `+.`, `.` and `*.` forms.
pub fn encode_domain_mrs(lines: &[String]) -> io::Result<Vec<u8>> {
    let mut keys: Vec<Vec<u8>> = Vec::new();
    for line in lines {
        let line = line.trim().to_ascii_lowercase();
        if line.is_empty() {
            continue;
        }
        keys.extend(domain_keys(&line));
    }
    keys.sort();
    keys.dedup();
    if keys.is_empty() {
        // The decoder rejects a set with no labels, and the compiler
        // rejects empty sets before encoding; fail honestly here.
        return Err(invalid("domain set has no usable entries".into()));
    }
    let payload = encode_domain_payload(&keys)?;
    Ok(zstd_raw_frame(&payload))
}

/// Encode CIDR ranges as an MRS file (behavior 1). Ranges are sorted
/// and merged; each becomes a (from, to) pair in the IPv6-mapped form.
pub fn encode_ipcidr_mrs(ranges: &mut [(IpAddr, IpAddr)]) -> io::Result<Vec<u8>> {
    let payload = encode_ipcidr_payload(ranges)?;
    Ok(zstd_raw_frame(&payload))
}

/// The stored keys for one domain line. A suffix line (bare or `+.`)
/// becomes TWO keys — the exact domain and its subdomains-only form —
/// because that is how mihomo's compiler expresses suffix semantics in
/// the trie: the real google.mrs fixture decodes to Exact+SubOnly pairs
/// for every suffix domain and never to a Suffix entry (its 1891 entries
/// are 1052 Exact + 839 SubOnly, zero Suffix). A `.` / `*.` line
/// becomes its single reversed key (the trailing `.`/`*` is the marker
/// the decoder reads back). A `+`-terminated key is never emitted.
fn domain_keys(line: &str) -> Vec<Vec<u8>> {
    if let Some(rest) = line.strip_prefix("+.") {
        let base = rest.to_ascii_lowercase();
        vec![
            base.bytes().rev().collect(),
            format!(".{}", base).bytes().rev().collect(),
        ]
    } else if line.starts_with('.') || line.starts_with("*.") {
        vec![line.to_ascii_lowercase().bytes().rev().collect()]
    } else {
        let base = line.to_ascii_lowercase();
        vec![
            base.bytes().rev().collect(),
            format!(".{}", base).bytes().rev().collect(),
        ]
    }
}

fn encode_domain_payload(keys: &[Vec<u8>]) -> io::Result<Vec<u8>> {
    let (leaves, label_bitmap, labels) = build_louds(keys);
    let mut out = Vec::new();
    out.extend_from_slice(b"MRS\x01");
    out.push(0u8); // domain
    out.extend_from_slice(&(keys.len() as i64).to_be_bytes());
    out.extend_from_slice(&0i64.to_be_bytes()); // no extra block
    out.push(1u8); // domain set version
    write_words(&mut out, &leaves);
    write_words(&mut out, &label_bitmap);
    out.extend_from_slice(&(labels.len() as i64).to_be_bytes());
    out.extend_from_slice(&labels);
    Ok(out)
}

fn encode_ipcidr_payload(ranges: &mut [(IpAddr, IpAddr)]) -> io::Result<Vec<u8>> {
    ranges.sort_by_key(|(from, _)| ip_key(*from));
    let mut merged: Vec<(IpAddr, IpAddr)> = Vec::new();
    for &(from, to) in ranges.iter() {
        if let Some(last) = merged.last_mut() {
            if ip_key(from) <= ip_key(last.1).saturating_add(1) {
                if ip_key(to) > ip_key(last.1) {
                    last.1 = to;
                }
                continue;
            }
        }
        merged.push((from, to));
    }
    let mut out = Vec::new();
    out.extend_from_slice(b"MRS\x01");
    out.push(1u8); // ipcidr
    out.extend_from_slice(&(merged.len() as i64).to_be_bytes());
    out.extend_from_slice(&0i64.to_be_bytes()); // no extra block
    out.push(1u8); // ipcidr set version
    out.extend_from_slice(&(merged.len() as i64).to_be_bytes());
    for (from, to) in &merged {
        out.extend_from_slice(&map_ip(*from));
        out.extend_from_slice(&map_ip(*to));
    }
    Ok(out)
}

/// Map an address to the 16-byte IPv6-mapped form the MRS range list
/// uses (v4 as ::ffff:a.b.c.d), mirroring `unmap` in `mrs.rs`.
fn map_ip(ip: IpAddr) -> [u8; 16] {
    match ip {
        IpAddr::V4(v4) => {
            let mut b = [0u8; 16];
            b[10] = 0xff;
            b[11] = 0xff;
            b[12..].copy_from_slice(&v4.octets());
            b
        }
        IpAddr::V6(v6) => v6.octets(),
    }
}

fn ip_key(ip: IpAddr) -> u128 {
    match ip {
        IpAddr::V4(v4) => u32::from(v4) as u128,
        IpAddr::V6(v6) => u128::from(v6),
    }
}

fn write_words(out: &mut Vec<u8>, words: &[u64]) {
    out.extend_from_slice(&(words.len() as i64).to_be_bytes());
    for w in words {
        out.extend_from_slice(&w.to_be_bytes());
    }
}

/// Build the LOUDS succinct trie for a sorted, deduplicated set of
/// reversed keys. Returns (leaves bitmap, label bitmap, label bytes),
/// each bitmap as u64 words with bit `i` in the low bit of word `i / 64`
/// — the mirror of `get_bit` in `mrs.rs`.
fn build_louds(keys: &[Vec<u8>]) -> (Vec<u64>, Vec<u64>, Vec<u8>) {
    // Node 0 is the root. Children are kept in byte order so the
    // encoding is canonical.
    let mut children: Vec<BTreeMap<u8, usize>> = vec![BTreeMap::new()];
    let mut terminal: Vec<bool> = vec![false];
    for key in keys {
        let mut node = 0usize;
        for &b in key {
            let next = match children[node].get(&b) {
                Some(&id) => id,
                None => {
                    let id = children.len();
                    children.push(BTreeMap::new());
                    terminal.push(false);
                    children[node].insert(b, id);
                    id
                }
            };
            node = next;
        }
        terminal[node] = true;
    }
    // BFS numbering is the LOUDS node order: node ids follow edge order
    // in the bitmap. Re-number breadth-first.
    let mut order: Vec<usize> = Vec::with_capacity(children.len());
    let mut queue: VecDeque<usize> = VecDeque::new();
    order.push(0);
    queue.push_back(0);
    while let Some(node) = queue.pop_front() {
        for &child in children[node].values() {
            order.push(child);
            queue.push_back(child);
        }
    }
    let n = order.len();
    let mut leaves_bits = vec![false; n];
    for (new_id, &old) in order.iter().enumerate() {
        leaves_bits[new_id] = terminal[old];
    }
    let mut bitmap: Vec<bool> = Vec::new();
    let mut labels: Vec<u8> = Vec::new();
    for &old in &order {
        for (&b, _) in &children[old] {
            bitmap.push(false);
            labels.push(b);
        }
        bitmap.push(true);
    }
    (pack_bits(&leaves_bits), pack_bits(&bitmap), labels)
}

fn pack_bits(bits: &[bool]) -> Vec<u64> {
    let mut words = vec![0u64; bits.len().div_ceil(64)];
    for (i, &b) in bits.iter().enumerate() {
        if b {
            words[i / 64] |= 1u64 << (i % 64);
        }
    }
    words
}

/// A minimal valid zstd frame holding `payload` in raw (stored) blocks:
/// magic + frame header (single segment, 4-byte content size) + blocks
/// of at most 128 KiB. No compression, no checksum, no dictionary.
fn zstd_raw_frame(payload: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(payload.len() + 16);
    out.extend_from_slice(&[0x28, 0xB5, 0x2F, 0xFD]); // magic
    out.push(0xA0); // FCS flag 2 (4-byte size) + single segment
    out.extend_from_slice(&(payload.len() as u32).to_le_bytes());
    const MAX_RAW: usize = 128 * 1024;
    let mut chunks = payload.chunks(MAX_RAW).peekable();
    while let Some(chunk) = chunks.next() {
        let last = chunks.peek().is_none();
        let header: u32 = ((chunk.len() as u32) << 3) | (0u32 << 1) | last as u32;
        out.extend_from_slice(&header.to_le_bytes()[..3]);
        out.extend_from_slice(chunk);
    }
    if payload.is_empty() {
        // A frame still needs one (empty) last block.
        out.extend_from_slice(&[0x01, 0x00, 0x00]);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::rules::mrs::parse_mrs;
    use crate::rules::provider::Entry;

    #[test]
    fn domain_round_trip_through_decoder() {
        let lines = vec![
            "google.com".to_string(),
            "+.mail.google.com".to_string(),
            ".example.com".to_string(),
            "*.wild.example.com".to_string(),
        ];
        let raw = encode_domain_mrs(&lines).unwrap();
        assert_eq!(&raw[..4], &[0x28, 0xB5, 0x2F, 0xFD]);
        let back = parse_mrs(&raw, Behavior::Domain).unwrap();
        // Suffix lines come back as Exact+SubOnly pairs, exactly like a
        // mihomo-compiled set; `.` / `*.` lines come back SubOnly.
        let mut got: Vec<(String, String)> = back
            .iter()
            .map(|e| match e {
                Entry::Domain { value, mode } => (value.clone(), format!("{:?}", mode)),
                _ => unreachable!(),
            })
            .collect();
        got.sort();
        assert_eq!(
            got,
            vec![
                ("example.com".to_string(), "SubOnly".to_string()),
                ("google.com".to_string(), "Exact".to_string()),
                ("google.com".to_string(), "SubOnly".to_string()),
                ("mail.google.com".to_string(), "Exact".to_string()),
                ("mail.google.com".to_string(), "SubOnly".to_string()),
                ("wild.example.com".to_string(), "SubOnly".to_string()),
            ]
        );
        // And the decoded set must actually match the way the real
        // fixture does: apex and subdomains both hit.
        let provider = crate::rules::provider::RuleProvider::from_entries(
            "t".into(),
            Behavior::Domain,
            back,
        );
        let geo = crate::geo::GeoData::default();
        let hits =
            |h: &str| provider.matches(&crate::common::TargetAddr::Domain(h.into(), 443), None, &geo);
        assert!(hits("google.com"));
        assert!(hits("www.google.com"));
        assert!(hits("mail.google.com"));
        assert!(!hits("example.com"));
        assert!(hits("a.example.com"));
        assert!(!hits("notgoogle.com"));
    }

    #[test]
    fn ipcidr_round_trip_through_decoder() {
        let mut ranges = vec![
            ("10.0.0.0".parse().unwrap(), "10.255.255.255".parse().unwrap()),
            ("192.168.0.0".parse().unwrap(), "192.168.255.255".parse().unwrap()),
            (
                "2001:db8::".parse().unwrap(),
                "2001:db8:0:ffff:ffff:ffff:ffff:ffff".parse().unwrap(),
            ),
        ];
        let raw = encode_ipcidr_mrs(&mut ranges).unwrap();
        let back = parse_mrs(&raw, Behavior::IpCidr).unwrap();
        assert_eq!(back.len(), 3);
        assert!(matches!(back[0], Entry::IpRange(_, _)));
    }

    #[test]
    fn overlapping_ranges_merge() {
        let mut ranges = vec![
            ("10.0.0.0".parse().unwrap(), "10.0.255.255".parse().unwrap()),
            ("10.0.128.0".parse().unwrap(), "10.1.0.0".parse().unwrap()),
        ];
        let raw = encode_ipcidr_mrs(&mut ranges).unwrap();
        let back = parse_mrs(&raw, Behavior::IpCidr).unwrap();
        assert_eq!(back.len(), 1);
    }

    #[test]
    fn raw_frame_decodes_with_ruzstd() {
        let payload = b"hello mrs".to_vec();
        let frame = zstd_raw_frame(&payload);
        let mut decoder =
            ruzstd::decoding::StreamingDecoder::new(std::io::Cursor::new(frame)).unwrap();
        let mut out = Vec::new();
        use std::io::Read;
        decoder.read_to_end(&mut out).unwrap();
        assert_eq!(out, payload);
    }

    #[test]
    fn empty_domain_set_is_an_error() {
        assert!(encode_domain_mrs(&[]).is_err());
    }
}
