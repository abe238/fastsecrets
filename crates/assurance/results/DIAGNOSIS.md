# T22 on the M5: how the diagnosis runs are read

Written on 2026-12-07, after the confirmation series failed (`SUMMARY-m5-2026-12-07.md`) and
before any diagnosis run. Committed before those runs, so the reading below cannot be fitted
to their results.

## What is being asked

Comparison (a) of T22, one fixed ciphertext against fresh random ones, showed a difference
at 10,000,000 measurements (max |t| = 6.359). Two kinds of cause are possible:

1. **Bytes.** The time of the decapsulation depends on the ciphertext's bytes. With a fixed
   key that could say something about the key. This would be a real finding against the
   pinned `ml-kem` build on this chip.
2. **Repetition.** The processor treats a computation it has seen many times differently
   from a new one. This depends on how often an input repeats, not on what it is, and says
   nothing about the key.

## The runs

All with `diagnose-timing.sh` and one binary, built once from commit `894b9f8`, which adds
the diagnosis modes (`timing --diag repro|arms`). The script prints the commit the folder is
at, which is a later one that adds only documents and results: `src/bin/timing.rs` is
unchanged since `894b9f8`. The binary's SHA-256 is
`0281bd96ecbd458e79ab79d44536767c5714ded39a19db4eed1b42b5191b9e94`, and it is checked again
before every run.

Numbers from this binary are compared only with each other, never with the runs of commit
`805154c`: new code can move the old code in memory. Only smoke runs of 100,000 measurements
were made before this file was committed, to see that the program works; none of them is a
finding.

One **arms run** is one process: one key, one fixed ciphertext `A`, a second fixed
ciphertext `B`, and four arms that take turns batch by batch, so every arm sees the same
stretch of machine time. 10,000,000 kept measurements per arm.

| Arm | Class 0 | Class 1 | Timing mode | What it is for |
|---|---|---|---|---|
| `FR` | `A` | random | off | Comparison (a) again, with the full table |
| `FF` | `A` | `B` | off | Both classes repeat equally often, so repetition cancels |
| `RR` | random | random | off | Null control: there is nothing to find |
| `FR+dit` | `A` | random | on | The same as `FR` with Apple's data-independent-timing mode |

**How many.** Two arms runs, each with a new key and new ciphertexts. If the reading is not
settled after two, two more: four in all, and no more. No other kind of run is added. Every
run starts with the positive control; a run whose control does not see its leak is void.

The Mac runs nothing else of ours during a run: no build, no test, no search, no call to
another machine. Until a run ends, the only work beside it is reading and writing files.
The load average at the start and the end is in each file. A run that began or ended above
a 1-minute load of 9 is kept and labeled, does not count, and is not one of the four.

## The rule

For one arm, with max |t| the largest size of t over the whole set and the 100 crops (the
same crops and the same threshold as T22):

- **Shows a difference:** max |t| at or above 4.5.
- **Clean:** max |t| below 3.5.
- **Near miss:** from 3.5 up to 4.5. Neither. It is stated as a near miss and counts for
  nothing: not as a difference, and not as a clean arm where the rule asks for one.
- **The sign** of an arm that shows a difference is the sign of t in the row that gives
  max |t| (t is class 0 minus class 1, so a negative sign means class 0 was faster).

Read in this order:

1. **`RR` shows a difference in any run:** the harness is not sound at this count. Nothing
   else in that run is read, and the harness is fixed first.
2. **`FF` shows a difference in any run:** the time depends on which ciphertext is
   decapsulated. That is cause 1, whatever `FR` did in that run. T22 stays failed.
3. **`FR` does not show a difference in an arms run:** a clean `FF` or a clean `FR+dit` in
   that run says nothing, because there was nothing to cancel or to remove. The run's `FR`
   result still counts as one more draw for point 4.
4. **Across all `FR` results (every draw): the sign.** Under cause 2 the repeated class is
   the one the processor has learned, so the difference has the same sign in every draw
   that shows one. Under cause 1 the fixed ciphertext is slower or faster than the average
   by chance, so the sign varies and some draws show nothing. A mixed sign among the draws
   that show a difference is read as cause 1.
5. **The split by predecessor** (same data, no extra run). The program prints, for each
   class, Welch's t of "the measurement before was class 0" minus "it was class 1", on the
   whole set and on crops 2, 10 and 50: four values per class.
   - In arm `FR`, class 0 is the fixed ciphertext. If one of its four values is at or
     beyond 4.5 in size and negative (the fixed ciphertext is faster right after itself),
     that is repetition seen directly.
   - In arm `FF`, each ciphertext is measured after itself and after the other one. If, in
     the same column, class 0's value is at or below -4.5 and class 1's is at or above 4.5
     (each one faster right after itself), that is repetition seen directly as well.
   - Either one supports cause 2. Their absence does not prove cause 1: a processor can
     remember more than the last computation.
   - The eight values of arm `RR` must stay inside 4.5. If they do not, the split is not
     sound in that run and is not read.
6. **`FR+dit` against `FR` in the same run:** if `FR` shows a difference and `FR+dit` is
   clean, in every run where `FR` shows one, the timing mode removes it. If both show it,
   the mode does not help.

Cause 2 is the reading only if all of these hold: `RR` clean in every run, `FF` clean in at
least two runs in which `FR` showed a difference, the same sign in every `FR` draw that
showed one, and the predecessor split of point 5 seen in at least one of those runs.
Anything less after the four runs is reported to the owner as "not settled", with what is
missing.

## What follows from each reading

- **Cause 1, timing mode removes it:** the reader switches the mode on around its own
  software unwrap on Apple silicon, T22 gets the mode too, and the T22 series is run again.
- **Cause 1, timing mode does not remove it:** a finding against `ml-kem` 0.3.4 on this
  chip. It goes to the owner with the options (wait for a fix upstream, another
  implementation, or ship with the exposure stated), and to the crate's maintainers.
- **Cause 2:** the software is not shown to leak, and comparison (a) as written cannot pass
  on this chip for a reason that is not about secrets. Changing what a failed release gate
  measures is the owner's decision. The evidence and a recommendation go to the owner;
  until they answer, T22 on the M5 stays recorded as failed.
- **Not settled:** it goes to the owner as it is, with the four files. T22 on the M5 stays
  recorded as failed.

In every case the Linux series is still owed, with the same arms minus the timing mode. On
Apple silicon the default key is a chip key and this code does not run for it, so Linux is
where software ML-KEM runs most. No Linux machine is arranged yet: a hosted CI machine is
shared and noisy and would be labeled so, and the owner's own server needs the owner's yes.

No run is dropped. Every file stays in this folder.
