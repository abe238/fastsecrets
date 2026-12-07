# W0: the release machines and the chip helper

Date: 2026-12-07. Evidence for `docs/pqc/plan-v4.md`: work step W0 (questions 2 and 3),
open items U3a and U3b.

## The question

The post-quantum chip key needs a small Swift helper. It must be built by the release
workflow, for Apple silicon and Intel in one file, and that one file must start on every Mac
1.0.0 supports. On a Mac that cannot hold such a key it must say so and not crash.

## What ran

A probe with the helper's shape (`probe.swift`): deployment target macOS 14, the macOS 26
chip type named behind an availability check, built for both chips and joined into one file.
The workflow (`probe.yml`) ran in a private scratch repository, never in the real one. It
built the probe on both macOS 26 images, ran it there, then ran each build on both macOS 15
images. Output: `probe-run.txt`.

## Result

| Machine | Image | Result |
|---|---|---|
| `macos-26` (Apple silicon) | macOS 26.7.2, Xcode 26.6, SDK 26.5, Swift 6.3.3 | builds; chip available; a chip ML-KEM-768 key was made |
| `macos-26-intel` | macOS 26.6.1, Xcode 26.6, SDK 26.5, Swift 6.3.3 | builds; no chip; making a key is refused with an error (`CryptoTokenKitError 1`), no crash |
| `macos-15` (Apple silicon) | macOS 15.8.2 | both builds start and answer "no, macOS older than 26" |
| `macos-15-intel` | macOS 15.7.9 | both builds start and answer "no, macOS older than 26" |

The build on Apple silicon reports `minos 14.0` and `sdk 26.5` for both halves of the file.
The Intel build's log shows those values for the Intel half only, because `otool` printed
one half there. Its Apple silicon half was compiled with the same macOS 14 target and did
start on the macOS 15 Apple silicon machine.

What this settles:

- The release workflow can build the helper on the macOS 26 images that W1 moved it to.
- One file serves both chips and starts on macOS 15, where it gives the plain "no".
- An Intel Mac on macOS 26 gets a clean refusal.
- The Apple silicon macOS 26 runner has a working chip. So CI can run the real helper
  against a real chip key, and a stand-in may only be needed where no chip exists. This is
  one observation of one image version. A test that depends on it must check
  `chip available` first and say "skipped" loudly when it is false.

The key made on the runner was a throwaway on GitHub's machine. Its wrapped form was dropped
in the same line that made it, and the machine is discarded after the job.

## Not shown

- macOS 14. GitHub offers no macOS 14 image any more, so "starts on macOS 14" is untested.
  The deployment target says it should. The plan must either find a macOS 14 machine or
  state macOS 15 as the oldest tested system.
- A real Intel Mac with a T2 chip. The Intel runner is a virtual machine with no chip.
- The helper itself. This is a probe with its shape.
