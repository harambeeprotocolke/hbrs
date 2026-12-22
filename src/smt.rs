//! Sparse-Merkle-tree read proofs and local verification.
//!
//! The node's read API answers with the value AND a witness that it belongs to
//! the state root. Verifying locally means the serving node cannot lie about a
//! value and a rolled-back read is detectable — the architecture's trustless
//! read path (`GET /api/v1/key`).
//!
//! Leaf = sha256(0x00 || sha256(key) || sha256(value)); branch =
//! sha256(0x01 || left || right); an empty child is 32 zero bytes.

use serde_json::Value;

/// A membership or non-membership witness.
#[derive(Debug, Clone, Default)]
pub struct Proof {
    pub key: Vec<u8>,
    pub present: bool,
    pub value: Vec<u8>,
    pub root: [u8; 32],
    pub leaf_depth: u8,
    pub siblings: Vec<[u8; 32]>,
    pub occupant_path: Option<[u8; 32]>,
    pub occupant_value: Option<[u8; 32]>,
}

/// Verify a proof against a state root. Needs no state and no trust in the
/// server.
pub fn verify_proof(p: &Proof, root: &[u8; 32]) -> bool {
    let kh = sha256(&p.key);
    let mut h = if p.present {
        let vh = sha256(&p.value);
        leaf_digest(&kh, &vh)
    } else if let Some(op) = &p.occupant_path {
        match &p.occupant_value {
            None => return false,
            Some(ov) => {
                if op == &kh {
                    return false;
                }
                leaf_digest(op, ov)
            }
        }
    } else {
        [0u8; 32]
    };

    for (i, sib) in p.siblings.iter().enumerate() {
        let depth = p.leaf_depth as i32 - 1 - i as i32;
        if depth < 0 {
            return false;
        }
        h = if bit_at(&kh, depth as usize) == 0 {
            branch_digest(&h, sib)
        } else {
            branch_digest(sib, &h)
        };
    }
    h == *root
}

/// Decode the wire proof object (Go's untagged `smt.Proof` JSON).
pub fn proof_from_json(v: &Value) -> Option<Proof> {
    let present = v.get("Present")?.as_bool()?;
    let key = b64_decode(v.get("Key")?.as_str().unwrap_or(""));
    let value = b64_decode(v.get("Value").and_then(|x| x.as_str()).unwrap_or(""));
    let root = h256_from_json(v.get("Root")?)?;
    let leaf_depth = v.get("LeafDepth").and_then(|x| x.as_u64()).unwrap_or(0) as u8;
    let siblings = v
        .get("Siblings")
        .and_then(|x| x.as_array())
        .map(|a| a.iter().filter_map(h256_from_json).collect())
        .unwrap_or_default();
    let occupant_path = v.get("OccupantPath").and_then(h256_from_json);
    let occupant_value = v.get("OccupantValue").and_then(h256_from_json);
    Some(Proof {
        key,
        present,
        value,
        root,
        leaf_depth,
        siblings,
        occupant_path,
        occupant_value,
    })
}

/// Decode a 32-byte hash expressed as a JSON number array or a hex string.
pub fn h256_from_json(v: &Value) -> Option<[u8; 32]> {
    match v {
        Value::Array(a) => {
            let mut out = [0u8; 32];
            for (i, x) in a.iter().take(32).enumerate() {
                out[i] = x.as_u64()? as u8;
            }
            Some(out)
        }
        Value::String(s) => {
            let s = s.trim_start_matches("0x");
            if s.len() != 64 {
                return None;
            }
            let mut out = [0u8; 32];
            for i in 0..32 {
                out[i] = u8::from_str_radix(&s[i * 2..i * 2 + 2], 16).ok()?;
            }
            Some(out)
        }
        _ => None,
    }
}

/// Decode a base64 value (Go's `[]byte` wire form).
pub fn b64_decode(s: &str) -> Vec<u8> {
    let mut out = Vec::new();
    let mut buf: u32 = 0;
    let mut bits = 0u32;
    for c in s.bytes() {
        let val = match c {
            b'A'..=b'Z' => c - b'A',
            b'a'..=b'z' => c - b'a' + 26,
            b'0'..=b'9' => c - b'0' + 52,
            b'+' => 62,
            b'/' => 63,
            b'=' => break,
            _ => continue,
        } as u32;
        buf = (buf << 6) | val;
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push((buf >> bits) as u8);
        }
    }
    out
}

fn bit_at(h: &[u8; 32], d: usize) -> u8 {
    (h[d >> 3] >> (7 - (d & 7))) & 1
}

fn leaf_digest(key_hash: &[u8; 32], value_hash: &[u8; 32]) -> [u8; 32] {
    let mut buf = [0u8; 65];
    buf[0] = 0x00;
    buf[1..33].copy_from_slice(key_hash);
    buf[33..].copy_from_slice(value_hash);
    sha256(&buf)
}

fn branch_digest(left: &[u8; 32], right: &[u8; 32]) -> [u8; 32] {
    let mut buf = [0u8; 65];
    buf[0] = 0x01;
    buf[1..33].copy_from_slice(left);
    buf[33..].copy_from_slice(right);
    sha256(&buf)
}

const K: [u32; 64] = [
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
];

/// SHA-256 (FIPS 180-4), implemented here so the SDK stays dependency-free.
pub fn sha256(data: &[u8]) -> [u8; 32] {
    let mut h: [u32; 8] = [
        0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19,
    ];

    let bit_len = (data.len() as u64).wrapping_mul(8);
    let mut msg = data.to_vec();
    msg.push(0x80);
    while msg.len() % 64 != 56 {
        msg.push(0);
    }
    msg.extend_from_slice(&bit_len.to_be_bytes());

    for chunk in msg.chunks_exact(64) {
        let mut w = [0u32; 64];
        for i in 0..16 {
            w[i] = u32::from_be_bytes([
                chunk[i * 4],
                chunk[i * 4 + 1],
                chunk[i * 4 + 2],
                chunk[i * 4 + 3],
            ]);
        }
        for i in 16..64 {
            let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
            let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16]
                .wrapping_add(s0)
                .wrapping_add(w[i - 7])
                .wrapping_add(s1);
        }

        let (mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut hh) =
            (h[0], h[1], h[2], h[3], h[4], h[5], h[6], h[7]);

        for i in 0..64 {
            let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let ch = (e & f) ^ ((!e) & g);
            let t1 = hh
                .wrapping_add(s1)
                .wrapping_add(ch)
                .wrapping_add(K[i])
                .wrapping_add(w[i]);
            let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let t2 = s0.wrapping_add(maj);
            hh = g;
            g = f;
            f = e;
            e = d.wrapping_add(t1);
            d = c;
            c = b;
            b = a;
            a = t1.wrapping_add(t2);
        }

        h[0] = h[0].wrapping_add(a);
        h[1] = h[1].wrapping_add(b);
        h[2] = h[2].wrapping_add(c);
        h[3] = h[3].wrapping_add(d);
        h[4] = h[4].wrapping_add(e);
        h[5] = h[5].wrapping_add(f);
        h[6] = h[6].wrapping_add(g);
        h[7] = h[7].wrapping_add(hh);
    }

    let mut out = [0u8; 32];
    for (i, word) in h.iter().enumerate() {
        out[i * 4..i * 4 + 4].copy_from_slice(&word.to_be_bytes());
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hex(b: &[u8]) -> String {
        b.iter().map(|x| format!("{x:02x}")).collect()
    }

    #[test]
    fn sha256_known_vectors() {
        assert_eq!(
            hex(&sha256(b"")),
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
        assert_eq!(
            hex(&sha256(b"abc")),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
    }

    fn single_leaf(key: &[u8], value: &[u8]) -> (Proof, [u8; 32]) {
        let kh = sha256(key);
        let vh = sha256(value);
        let root = leaf_digest(&kh, &vh);
        (
            Proof {
                key: key.to_vec(),
                present: true,
                value: value.to_vec(),
                root,
                leaf_depth: 0,
                siblings: vec![],
                occupant_path: None,
                occupant_value: None,
            },
            root,
        )
    }

    #[test]
    fn verifies_single_leaf_and_rejects_tamper() {
        let (mut proof, root) = single_leaf(b"greeting", b"hello");
        assert!(verify_proof(&proof, &root));
        proof.value = b"tampered".to_vec();
        assert!(!verify_proof(&proof, &root));
    }

    #[test]
    fn verifies_branch_and_rejects_wrong_sibling() {
        // Two keys with opposite first hash bits.
        let mut left = Vec::new();
        let mut right = Vec::new();
        for i in 0..10_000u32 {
            let cand = format!("k{i}");
            if bit_at(&sha256(cand.as_bytes()), 0) == 0 {
                left = cand.into_bytes();
            } else {
                right = cand.into_bytes();
            }
            if !left.is_empty() && !right.is_empty() {
                break;
            }
        }
        let kl = sha256(&left);
        let kr = sha256(&right);
        let hl = leaf_digest(&kl, &sha256(b"L"));
        let hr = leaf_digest(&kr, &sha256(b"R"));
        let root = branch_digest(&hl, &hr);
        let proof = Proof {
            key: left,
            present: true,
            value: b"L".to_vec(),
            root,
            leaf_depth: 1,
            siblings: vec![hr],
            occupant_path: None,
            occupant_value: None,
        };
        assert!(verify_proof(&proof, &root));
        let mut bad = proof.clone();
        bad.siblings = vec![hl];
        assert!(!verify_proof(&bad, &root));
    }

    #[test]
    fn decodes_wire_proof() {
        let (proof, root) = single_leaf(b"greeting", b"hello");
        let value = serde_json::json!({
            "Key": "Z3JlZXRpbmc=",
            "Present": true,
            "Value": "aGVsbG8=",
            "Root": root.to_vec(),
            "LeafDepth": 0,
            "Siblings": [],
            "OccupantPath": null,
            "OccupantValue": null,
        });
        let decoded = proof_from_json(&value).expect("decode");
        assert!(verify_proof(&decoded, &root));
        assert_eq!(decoded.value, proof.value);
    }
}
