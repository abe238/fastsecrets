# W4b: a chip key that needs a prompt fails at once, and the Intel machine says no

Date: 2026-12-07. Evidence for `docs/pqc/plan-v4.md`: work step W4b, 5.2 item 4 (a chip
key that needs Touch ID or a passcode is never used and never shows a prompt), and U3b.

## The question

A chip key file says "access control: none". If the key behind it in fact needs the user
(Touch ID or a passcode), a read must fail at once and must never put a prompt on the
screen. The review of W4b found that the binary's P-256 step had no rule against prompts.
The fix loads the key with a context that forbids interaction. Does that work against a
real key that needs the user?

No such key was made on the owner's Mac. The proof ran where no person's screen is
involved.

## What ran

The `chip` job of the `ci` workflow on commit `4f2c30d` of branch `claude/pqc-w4b-chip`
(run 47893253258, job 146888869008), on GitHub's `macos-26` machine (Apple silicon, image
`macos-26-arm64`, version 20261130.0538.1). The step "a key that needs a prompt fails at
once" builds the test-only tool `tests/chip-prompt-key/main.swift` and runs the test
`a_key_that_needs_a_prompt_fails_at_once` (`tests/chip_real.rs`). The decisive log lines
are in `chip-job-lines.txt`.

The test, in order:

1. The tool makes one chip key pair (P-256 and ML-KEM-768) with the user-presence flag.
   The log says which flag: `made with the flag userPresence`.
2. A control: the tool loads the P-256 half with prompts allowed and tries one key
   exchange. The test counts the control only when it is still blocked after 3 seconds and
   has to be killed. Any other end fails the test with `CANNOT PROVE HERE`. The log:
   `control: still blocked when killed after 3 s`.
3. (a) The product reads a file written to that key, with a key file that says "access
   control: none". Required: it ends in under 2 seconds, exit 1, nothing on standard
   output, the line "the chip key needs a prompt (Touch ID or a passcode), which is never
   shown" on standard error, at most one helper start, no index written.
4. (b) The chip helper is asked directly for the ML-KEM step with that key. Required: it
   ends in under 2 seconds, exit 1, no answer.
5. (c) The product reads with the key file as the key was made (its access-control line
   is not "none"). Required: refused by the key file reader, no helper start.

## Result

The test passed: all of 3, 4 and 5 held, after a control that blocked.

It ran a second time, on the merge commit `5acad10` of `claude/pqc-1.0-integration` (run
47895417712), with the same lines: the same flag, a control that blocked, the test passed.

In the first run, on `macos-26-intel` (image `macos-26`, version 20260824.0517.1, job
146888869242), the product's helper answered `no: no Secure Enclave` and the test
`the_intel_mac_answers_no` passed. On the Apple silicon machine the helper answered `yes`.

## What this does not show

- It is two runs on one kind of machine, with nobody at the machine.
- The control loads the key through CryptoKit. The product loads it through the Security
  framework's calls. The control shows that this machine asks for the user before it uses
  the key. It does not show what the product's own path would do without the context.
  Check (a) carries that part: the product got the "needs a prompt" answer, which it gives
  only for three error codes that mean "the user is needed and may not be asked".
- No Mac in use, with Touch ID set up, has run this test. On the owner's Mac the mechanism
  is covered only by a unit test that the context is made and forbids interaction.
- The stock round trip of set C does not run in CI (no stock age there). It runs on the
  owner's Mac with scratch copies of age 1.4.0 and plugin 0.3.0.
