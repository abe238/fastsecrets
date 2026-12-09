# T16 diagnosis on the M5: where a post-quantum chip read spends its time

Date: 2026-12-09, 00:06 to 00:11 UTC (2026-12-08 PT), after the failed chip gate (`../t16-real/`). Four
sessions, each with one throwaway post-quantum chip key (2 Secure Enclave keys, made through
the real helper by `u19tool make`, key file mode 600 in a temporary folder, removed at the
end; last line of each log). 4 chip keys in all. Every read was right (720 of 720).

The binaries: the release build of `claude/pqc-t16-speed` at `d122388` (the integration
branch plus seven trace marks) for `traced-*.log`, and three builds of the same commit with
the diagnosis-only switches of `diag-only-variantsN.diff` for `variantsN-*.log`. Those
switches were never committed. Times below are medians (59 reads in the traced session, 39
per variant; the first read of each left out), in ms since the binary's first trace mark,
so process start and exit are not in them (T16's 16.22 ms against the 13.76 ms here puts
them near 2.5 ms). The Mac was not idle: a build ran beside it (load about 3).

## The read with the option of 5.9 off (a helper started per read)

| Mark | ms |
|---|---|
| index read, helper spawned | 0.42 |
| P-256 key loaded (with the no-prompt context) | 3.66 |
| P-256 exchange done | 9.18 |
| helper's output closed | 12.38 |
| helper exited (the reader waits for it, polling every 1 ms) | 13.58 |
| end | 13.76 |

The helper is the slow side. Started alone with no request, it takes 8.5 ms against 5.0 ms
for `/usr/bin/true` measured the same way (a tiny Swift program with Foundation: 7.8;
creating the no-prompt `LAContext` adds about 1.4).

## What each change gave (median of the end mark)

| Variant | Option off | Option on |
|---|---|---|
| As built | 13.70 | 9.82 |
| Exit wait polled every 50 µs instead of 1 ms | 12.59 | (no helper exit) |
| The ML-KEM answer awaited before the P-256 step | 16.89 | 11.18 |
| No timing-mode guard around the P-256 step | 12.70 (12.58 with it) | 9.82 (9.73 with it) |
| P-256 key loaded without the no-prompt context | 11.03 (12.16 with it) | 7.51 (9.67 with it) |

- The timing-mode guard costs nothing measurable.
- Waiting for the helper's exit in 1 ms steps costs about 1.1 ms per read with the option
  off.
- The chip runs the two steps better side by side than one after the other.
- The no-prompt context on the P-256 key costs about 2.1 ms per read in the binary (loading
  the key goes from about 1.1 to 2.9 ms). The helper loads its ML-KEM key with the same kind
  of context; its cost there was not measured.
  The context is a review fix (plan, sixth to eighth updates; 5.2): a key that needs Touch
  ID or a passcode must fail at once instead of holding a read on a prompt, and a running
  helper must never serve later callers on one approval. It stays unless the owner says
  otherwise.
