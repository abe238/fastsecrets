#!/bin/bash
# The December 9 timing program, unchanged, on the released 1.1.0 (the "on-demand build" rows)
# and a second copy of 1.1.0 (the "default build" rows, a check on noise), against the released 0.6.0. Owner's yes: 2026-12-31.
cd "<fastsecrets checkout>" || exit 2
export FASTSECRETS_SPEED_PREFIX_DEFAULT="<scratch>/v110copy" FASTSECRETS_SPEED_PREFIX_ONDEMAND="<scratch>/v110"
export FASTSECRETS_SPEED_BASELINE="<scratch>/base/fastsecrets-aarch64-apple-darwin/bin/fastsecrets" FASTSECRETS_SPEED_OUT="<scratch>/out"
FASTSECRETS_SPEED_REAL_CHIP=the-owner-said-yes /usr/bin/caffeinate -i "<scratch>/chip_speed" --ignored --nocapture > "<scratch>/run.log" 2>&1
rc=$?
echo "exit $rc"; tail -5 "<scratch>/run.log"; git status --short; exit $rc
