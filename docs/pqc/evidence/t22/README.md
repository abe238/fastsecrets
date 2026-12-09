# T22 evidence: the timing test of the post-quantum code

A copy of `crates/assurance/results/` from branch `claude/pqc-w2-assurance` at `a37a520`, so the
tree that is tagged holds what the README cites. The files are unchanged.

Read them in this order:
1. `SUMMARY-m5-2026-12-07.md`: the first M5 run, which failed.
2. `DIAGNOSIS.md` and `DIAGNOSIS-READINGS-m5-2026-12-07.md`: the search for the cause.
3. `RERUN.md` and `RERUN-READINGS-m5-2026-12-07.md`: the M5 rerun with the
   data-independent-timing mode on.
4. `LINUX.md`, `LINUX-READINGS-2026-12-07.md`, `LINUX-ARMS.md` and
   `LINUX-ARMS-READINGS-2026-12-08.md`: one AMD EPYC 9354P in a hosted virtual machine.
5. `PROTOCOL.md`: how each run was done.

What the README may say about these results is fixed by plan section 9 ("The timing result").
