# W0: a post-quantum chip key against stock age 1.4.0 and age-plugin-se 0.3.0

Date: 2026-12-07. Evidence for `docs/pqc/plan-v4.md`: work step W0, test T19 (the round
trip), open item U16 (the key file format).

## Result

The last run passed 23 of 23 checks (`results-run3.txt`). The first run failed 6 of 22
(`results-run1-key-file-layout-not-read.txt`) and that failure is the finding below.

| Check | Result |
|---|---|
| Stock age writes, the reader opens it with the chip, key made by the stock plugin | ok (binary, armored, and with a file key as second recipient) |
| Stock age writes, the reader opens it with the chip, key made by the spike's key maker | ok (the same three files) |
| The pinned `age` crate (0.13.0) writes, stock age with the plugin reads, plugin key | ok |
| The pinned `age` crate writes, stock age with the plugin reads, our key and a key file we composed | ok |
| The plugin derives the same recipient from a key file we composed | ok |
| A file for one chip key opens with the other | refused by the reader and by stock age |
| Control: stock age writes and stock age with the plugin reads | ok |

Stock age names the entry type `mlkem768p256tagv2` and reports the file as post-quantum
(`age-inspect --json`, in the results file).

## The finding (U16)

The reader in the spike could not use a key file made by the stock plugin. The wrapped key
inside the identity line has the layout the spike assumed: a 2-byte length, the P-256 blob
(324 bytes here), a 2-byte length, the ML-KEM-768 blob (1,489 bytes here). The comment lines
above it do not. The plugin writes, for a key made with `keygen --pq`:

```
# created: ...
# access control: none
# public key: age1se1...                       the classic form of the P-256 half
# public key (post-quantum): age1tagpq1...     the recipient to encrypt to
AGE-PLUGIN-SE-1...
```

The spike looked for the post-quantum recipient in the plain `# public key:` line. With the
three-line change in `patch-u16.py` the reader takes it from the
`# public key (post-quantum):` line, and every check passes.

What this means for the build (W4, W4b):

- The 1.0.0 key file parser reads the plugin's layout: the post-quantum recipient from its
  own comment line, and it checks that the plain comment is the same P-256 point.
- 1.0.0 writes exactly this layout, so a key made by fastsecrets works with stock age and
  the plugin, and a key made by the plugin works with fastsecrets.
- The plain `# public key: age1se1...` line is a classic recipient. Nothing in 1.0.0 may
  print it as "your public key" or accept it in a recipients file (D4 already refuses it).
- A unit test gets this layout as a fixture, with made-up blobs.

## What ran

- The reader: the spike in `../../spike-chip-read/` (the product at `93f77bb` plus
  `patch.py`), then `patch-u16.py`. The product's own chip code does not exist yet. T19
  repeats this round trip against the product.
- Backends: `helper-kem` (the chosen design) for every check, `helper-both` once per key.
- `roundtrip.py SPIKE_DIR STOCK_BIN_DIR FIXTURES_DIR`. Every child program has a 30-second
  limit, so a hidden prompt would show as `TIMEOUT`. None did.

## The stock tools

Fetched into an empty scratch folder outside the repository and run from there. The
versions installed on the test Mac (age 1.3.2, plugin 0.2.1) were not changed, and the
`PATH` of every stock call held only the scratch folder, `/usr/bin` and `/bin`. The harness
checks that before it makes a key.

| File | Source | Size | SHA-256 |
|---|---|---|---|
| `age-v1.4.0-darwin-arm64.tar.gz` | `github.com/FiloSottile/age/releases/download/v1.4.0/` | 18,128,277 bytes | `4df1e454ac5385da12332df159e74c1c834cd59aac80dc084d0dcac3a9ce4876` |
| `age-plugin-se-v0.3.0-macos.zip` | `github.com/remko/age-plugin-se/releases/download/v0.3.0/` | 215,944 bytes | `c1950c6804d76ba8d7ea28bc935f56dedb6d38c4f99dd57998d3d07027e52df9` |

Both programs are signed ad hoc (no developer identity), as their projects ship them. The
age archive's Sigsum proof was not verified: no verifier is installed on the test Mac.

## Keys made

Three runs. Each run made one post-quantum identity with the stock plugin
(`keygen --pq --access-control none`) and one with the spike's key maker: 6 identities, which
is 12 chip keys (a P-256 and an ML-KEM-768 key each), and 3 software keys that were not
used. No user-presence flag, so no prompt. Each wrapped form lived only in the memory of the
harness and in pipes to its child programs. Nothing was written to disk, no keychain item
was made, and no real store or key file was opened. The harness deletes its run folder
first and last.

## Not shown

- Keys with a user-presence flag (Touch ID or passcode). That needs a person at the Mac.
- Any Mac but one M5 Pro on macOS 27.2.1. No Intel Mac, no macOS 26.
- The plugin on Linux or Windows, where it has no chip.
- The product: this is the spike's reader.
