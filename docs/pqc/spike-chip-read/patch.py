# SPIKE: patches the scratch copy of the product source so its reader can open a
# post-quantum chip entry. Each replacement must match exactly once.
import sys

root = sys.argv[1]


def patch(rel, pairs):
    p = f"{root}/{rel}"
    s = open(p).read()
    for old, new in pairs:
        assert s.count(old) == 1, (rel, old[:60], s.count(old))
        s = s.replace(old, new)
    open(p, "w").write(s)


patch("Cargo.toml", [(
    'zeroize = "1"\n',
    'zeroize = "1"\n# SPIKE: the joining step of the hybrid scheme.\nsha3 = "0.12"\n',
)])

patch("src/lib.rs", [(
    "pub mod se_macos;\n",
    "pub mod se_macos;\n#[cfg(target_os = \"macos\")]\npub mod pqtag;\n",
)])

patch("src/keyfile.rs", [
    (
        "pub enum Ident {\n",
        "/// SPIKE: a post-quantum Secure Enclave identity (P-256 blob and ML-KEM-768 blob).\n"
        "pub struct SePqKey {\n"
        "    pub p256: Zeroizing<Vec<u8>>,\n"
        "    pub mlkem: Zeroizing<Vec<u8>>,\n"
        "    /// ML-KEM-768 public key (1184 bytes), then the P-256 point in x9.63 form (65).\n"
        "    pub pub1249: Vec<u8>,\n"
        "}\n\n"
        "pub enum Ident {\n",
    ),
    (
        "    pub se: Option<SeKey>,\n",
        "    pub se: Option<SeKey>,\n    pub sepq: Option<SePqKey>,\n",
    ),
    (
        '                if v.starts_with(b"age1tag1") || v.starts_with(b"age1se1") {\n',
        '                if v.starts_with(b"age1tag1") || v.starts_with(b"age1se1") || v.starts_with(b"age1tagpq1") {\n',
    ),
    (
        "    let mut se = None;\n",
        "    let mut se = None;\n    let mut sepq = None;\n",
    ),
    (
        '        } else if is_pq_handle(&se_handles[0]) {\n'
        '            unsupported = Some("post-quantum Secure Enclave identity");\n',
        '        } else if is_pq_handle(&se_handles[0]) {\n'
        '            // SPIKE: accept the post-quantum form when the comment holds its public key.\n'
        '            let d = &se_handles[0];\n'
        '            let n1 = (usize::from(d[0]) << 8) | usize::from(d[1]);\n'
        '            let pk = pubs.first().and_then(|p| std::str::from_utf8(p).ok()).and_then(bech32::decode);\n'
        '            match pk {\n'
        '                Some((hrp, data))\n'
        '                    if hrp == "age1tagpq"\n'
        '                        && data.len() == 1249\n'
        '                        && pubs.len() == 1\n'
        '                        && !access.is_empty()\n'
        '                        && access.iter().all(|a| *a == b"none") =>\n'
        '                {\n'
        '                    sepq = Some(SePqKey {\n'
        '                        p256: Zeroizing::new(d[2..2 + n1].to_vec()),\n'
        '                        mlkem: Zeroizing::new(d[2 + n1 + 2..].to_vec()),\n'
        '                        pub1249: data,\n'
        '                    });\n'
        '                }\n'
        '                _ => unsupported = Some("post-quantum Secure Enclave identity"),\n'
        '            }\n',
    ),
    (
        "    KeyFile { order, se, unsupported }",
        "    if !cfg!(target_os = \"macos\") {\n        sepq = None;\n    }\n    KeyFile { order, se, sepq, unsupported }",
    ),
])

patch("src/decrypt.rs", [
    (
        "    se: Option<SeIdentity<'a>>,\n    age_key: &'a OsStr,\n",
        "    se: Option<SeIdentity<'a>>,\n"
        "    #[cfg(target_os = \"macos\")]\n"
        "    sepq: Option<crate::pqtag::PqSeIdentity<'a>>,\n"
        "    age_key: &'a OsStr,\n",
    ),
    (
        "        Decrypter { keyfile, se, age_key, age_bin }\n",
        "        Decrypter {\n"
        "            keyfile,\n"
        "            se,\n"
        "            #[cfg(target_os = \"macos\")]\n"
        "            sepq: keyfile.sepq.as_ref().map(crate::pqtag::PqSeIdentity::new),\n"
        "            age_key,\n"
        "            age_bin,\n"
        "        }\n",
    ),
    (
        "            .chain(self.se.as_ref().map(|s| s as &dyn age::Identity))\n            .collect();\n",
        "            .chain(self.se.as_ref().map(|s| s as &dyn age::Identity))\n"
        "            .chain(self.sepq.as_ref().map(|s| s as &dyn age::Identity))\n"
        "            .collect();\n",
    ),
])

patch("src/p256tag.rs", [(
    "/// `piv-p256` (age-plugin-yubikey's stanza, also written by age-plugin-se for `age1se1`):\n",
    "/// SPIKE: HPKE base mode key schedule and open for a KEM whose shared secret is already\n"
    "/// in hand (the hybrid scheme's joining step is done by the caller).\n"
    "pub(crate) fn open_base(suite: &[u8], shared: &[u8; 32], body: &[u8], info: &[u8]) -> Option<Zeroizing<[u8; 16]>> {\n"
    "    let psk_id_hash = labeled_extract(suite, b\"\", b\"psk_id_hash\", b\"\");\n"
    "    let info_hash = labeled_extract(suite, b\"\", b\"info_hash\", info);\n"
    "    let mut ks = Vec::with_capacity(65);\n"
    "    ks.push(0u8);\n"
    "    ks.extend_from_slice(&psk_id_hash[..]);\n"
    "    ks.extend_from_slice(&info_hash[..]);\n"
    "    let secret = labeled_extract(suite, &shared[..], b\"secret\", b\"\");\n"
    "    let mut key = Zeroizing::new([0u8; 32]);\n"
    "    let mut nonce = [0u8; 12];\n"
    "    labeled_expand(suite, &secret, b\"key\", &ks, &mut key[..]);\n"
    "    labeled_expand(suite, &secret, b\"base_nonce\", &ks, &mut nonce);\n"
    "    open_body(&key, &nonce, body)\n"
    "}\n\n"
    "/// `piv-p256` (age-plugin-yubikey's stanza, also written by age-plugin-se for `age1se1`):\n",
)])
print("patched")
