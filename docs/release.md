# Releasing Boring Remote

A release is done when **every buyer** can get it: people who already have the app (in-app update),
people who reinstall (install lines on /remote), and people who buy tomorrow (the purchase email).
Skip one and that group stays on the old version. 1.8.x shipped without step 5, so new buyers kept
getting 1.7.x; without the Windows entry in the feed, Windows owners saw no update at all.

## Build and hold (no buyer sees anything)

1. Tests green on both: Mac `run-tests.sh` + headless harness, Windows `run-tests.ps1` + `test_headless_windows.py` on the build PC.
2. Push the branch. Local tag `vX.Y.Z` on the release commit (build-mac needs it; push the tag at go-live).
3. `boring/release/release-windows build --branch <b> --ref <sha> <win out>` (MSI from the build PC, no GitHub Actions).
4. `boring/release/build-mac vX.Y.Z <mac out>` (needs `CARGO_TARGET_DIR` unset and a python3 with dmgbuild, cryptography, Pillow).
5. `boring/release/release-windows feed <mac out> <msi> <signed out>`, then `boring/release/sign-release <signed out>`.
6. `boring/release/source-tarball.sh <sha> <dir>` (AGPL source for /remote/source).
7. Install both on real machines and run a session each way (spec story 49). Then the owner says "go live".

## Go live (all of it, same sitting)

1. **R2 uploads.** Never fetch a release URL before its upload finishes: Cloudflare caches the 404 for 4 hours (purge by URL if it happens).
   - `voicenator-updates/remote/`: DMG and signed zip (the feed's Mac url, install.sh)
   - `boring-store-downloads/remote/updates/`: `<v>-macos-arm64.app.tar.xz` (Mac in-app update, via fulfillment `/update`)
   - `boring-store-downloads/remote/`: DMG and MSI (the purchase email)
2. **Site PR, boring-labs-site:**
   - MSI, feed and `.sig` in `public/downloads/`
   - `install.sh` (VERSION, zip sha)
   - `install.ps1` (`$Version`, `$Build` = MSI ProductVersion, `$Sha256`)
   - `/remote` page (versions, date, both SHAs)
   - Source tarball and its row on `/remote/source`

   Merge it, and Cloudflare builds from the push.
3. **Purchase email (new buyers):**
   - In the vault, set `the-boring-remote` → `release` in `Brands/boring-labs/products/REGISTRY.json` to the new `version`, `r2_key`, `sha256` and `windows.r2_key`/`sha256`.
   - Run `Tools/launch-kit/gen-fulfillment-map --js` and copy the output to boring-store-fulfillment `src/products.generated.js`.
   - Open a PR there and merge it. The Worker builds from the push.
4. **Check, from outside, every URL a buyer touches:**
   - `curl -sI` the feed, `.sig`, MSI, `install.sh`, `install.ps1`, both R2 files and the source tarball. All must return 200.
   - Check the feed's `.sig` against `boring/update-pubkeys.json`.
   - Check that a 1.x app sees the new version.
5. Push the tag. Close any superseded release PR.
