# W0 follow-up to the spike's patch.py: read the key file layout that age-plugin-se 0.3.0
# really writes for a post-quantum key. It carries two comments, the classic
# "# public key: age1tag1..." and "# public key (post-quantum): age1tagpq1...".
import sys
p = f"{sys.argv[1]}/src/keyfile.rs"
s = open(p).read()
pairs = [
    ("    let mut pubs: Vec<&[u8]> = Vec::new();\n",
     "    let mut pubs: Vec<&[u8]> = Vec::new();\n    let mut pq_pubs: Vec<&[u8]> = Vec::new();\n"),
    ("                    pubs.push(v);\n                }\n            }\n            continue;\n",
     "                    pubs.push(v);\n                }\n"
     "            } else if let Some(v) = line.strip_prefix(b\"# public key (post-quantum): \") {\n"
     "                pq_pubs.push(v);\n            }\n            continue;\n"),
    ("            let pk = pubs.first().and_then(|p| std::str::from_utf8(p).ok()).and_then(bech32::decode);\n",
     "            // The plugin's own layout names the post-quantum key in its own comment; the\n"
     "            // spike's first layout had it in the plain comment.\n"
     "            let pubs = if pq_pubs.is_empty() { &pubs } else { &pq_pubs };\n"
     "            let pk = pubs.first().and_then(|p| std::str::from_utf8(p).ok()).and_then(bech32::decode);\n"),
]
for old, new in pairs:
    assert s.count(old) == 1, (old[:50], s.count(old))
    s = s.replace(old, new)
open(p, "w").write(s)
print("patched")
