# The boring/ suite on Windows (ticket 08), the counterpart of run-tests.sh: the suites that run here,
# then the headless harness against a SYSTEM Target on this PC (boring/headless/test_headless_windows.py,
# which builds the test binary with build_bin.py first). Needs the build env (on the build PC:
# . C:\BoringBuild\scripts\env.ps1), an elevated shell and a user logged in at the console.
# BORING_SKIP_HEADLESS=1 skips the harness. test_rebrand.py stays on the Mac (it pipes into a bare
# `tar -x`); the Windows build's own rebrand step runs rebrand.py and check.py.
Set-Location $PSScriptRoot
python -m unittest boring/test_pins.py boring/test_msi.py boring/test_check_workflows.py
if ($LASTEXITCODE) { exit $LASTEXITCODE }
if ($env:BORING_SKIP_HEADLESS -ne '1') {
  python -m unittest boring/headless/test_headless.py boring/headless/test_headless_windows.py
  if ($LASTEXITCODE) { exit $LASTEXITCODE }
}
