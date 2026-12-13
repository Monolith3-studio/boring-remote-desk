#!/usr/bin/env bash
# The boring/ suite; boring/release/build-mac runs it on the fresh tag checkout before any build.
set -euo pipefail
cd "$(dirname "$0")"
python3 -m unittest boring/test_rebrand.py boring/test_pins.py boring/test_dmg.py boring/test_msi.py \
  boring/test_check_workflows.py boring/release/test_build_mac.py
# Headless access (ADR 0006): a real --server Target and --headless verbs against it. Builds a
# rebranded, UI-less copy under $CARGO_TARGET_DIR first (boring/headless/build-bin.sh). Mac only for
# now; BORING_SKIP_HEADLESS=1 skips it (no cargo here, or a quick run of the rest).
if [ "${BORING_SKIP_HEADLESS:-}" != 1 ]; then
  python3 -m unittest boring/headless/test_headless.py boring/headless/test_switch.py boring/headless/test_wrapper.py
fi
