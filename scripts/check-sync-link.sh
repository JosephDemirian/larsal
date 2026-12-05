#!/usr/bin/env bash
# E16-S7a check 7: larsal-ffi without its `sync` feature links nothing of
# larsal-sync. Fails when larsal-ffi's tree (default features, `net` and every
# other feature its Cargo.toml lists; every target; normal and build edges)
# holds larsal-sync, when the tree with `sync` does not, or when any tree cannot
# be read whole: cargo failed, the feature is missing, or the list lacks a crate
# every tree holds. The features that name sync on purpose are `sync` and
# `test-seams` (E16-S9: the Swift tests' seams, sync plus larsal-sync's test
# server); every other one must not link it. `net,sync` (the app's release core)
# must not link larsal-server, the test server's. Fails too when
# scripts/build-core.sh asks for anything but `net,sync` in its release line, names
# `test-seams` outside its debug line or asks --all-features, or when
# scripts/repro-build.sh (with its `rsync` taken out first) names `sync`,
# `test-seams` or --all-features: E16-S9 turns sync on in the app build through
# build-core.sh alone.
#
# The script checks are a text match. They cannot see a feature assembled at run
# time (`f=sy; f+=nc`), one set from an environment variable or a wrapper, one
# asked by another script, or one from Cargo config. The real build is what
# proves the link.
#
#   scripts/check-sync-link.sh
set -euo pipefail
cd -P "$(dirname "$0")/.."
command -v cargo >/dev/null || . "$HOME/.cargo/env"
red() {
  echo "$1"
  echo "check-sync-link: FAIL"
  exit 1
}
# Sets `names` to one lane's package names. The list is read whole first: a pipe
# into `grep -q` cuts it short, and pipefail then reads a match as no match.
lane() {
  local list crate
  list=$(cargo tree --offline --locked -p larsal-ffi "$@" --target all -e no-dev \
    --prefix none -f '{p}') || red "cargo tree failed with: ${*:-default features}"
  names=$'\n'$(printf '%s\n' "$list" | sed 's/ .*//' | sort -u)$'\n'
  for crate in larsal-ffi larsal-format larsal-platform larsal-crypto; do
    case $names in
      *$'\n'"$crate"$'\n'*) ;;
      *) red "the tree with ${*:-default features} is cut short: no $crate" ;;
    esac
  done
}
links_sync() {
  case $names in
    *$'\n'larsal-sync$'\n'*) return 0 ;;
    *) return 1 ;;
  esac
}
build_core=$(cat scripts/build-core.sh)
case $build_core in
  *--all-features*) red "scripts/build-core.sh asks for --all-features" ;;
esac
grep -qx 'release_features=(--features net,sync)' scripts/build-core.sh ||
  red "scripts/build-core.sh: the release core is not net,sync"
grep -qx 'debug_features=(--features net,sync,test-seams)' scripts/build-core.sh ||
  red "scripts/build-core.sh: the debug core is not net,sync,test-seams"
[ "$(grep -c 'test-seams' scripts/build-core.sh)" -eq "$(grep -c '^debug_features=' scripts/build-core.sh)" ] ||
  red "scripts/build-core.sh names test-seams outside its debug line"
repro_build=$(cat scripts/repro-build.sh)
repro_build=${repro_build//rsync/}
case $repro_build in
  *sync* | *test-seams* | *--all-features*) red "scripts/repro-build.sh asks for sync itself: build-core.sh --release does" ;;
esac
others=$(sed -n '/^\[features\]/,/^\[/s/^\([A-Za-z0-9_-][A-Za-z0-9_-]*\) *=.*/\1/p' \
  crates/larsal-ffi/Cargo.toml)
fail=0
lane
if links_sync; then
  echo "larsal-ffi with default features links larsal-sync"
  fail=1
fi
for feature in $(printf '%s\n' net $others | sort -u); do
  [ "$feature" != sync ] && [ "$feature" != test-seams ] || continue
  lane --features "$feature"
  if links_sync; then
    echo "larsal-ffi with feature '$feature' links larsal-sync"
    fail=1
  fi
done
lane --features sync
links_sync || red "larsal-ffi with sync shows no larsal-sync: this check reads nothing"
lane --features net,sync
case $names in
  *$'\n'larsal-server$'\n'*) red "larsal-ffi with net,sync (the release core) links larsal-server" ;;
esac
lane --features test-seams
links_sync || red "larsal-ffi with test-seams shows no larsal-sync"
case $names in
  *$'\n'larsal-server$'\n'*) ;;
  *) red "larsal-ffi with test-seams shows no larsal-server: this check reads nothing" ;;
esac
[ "$fail" -eq 0 ] || red "larsal-ffi links larsal-sync without its sync feature"
echo "larsal-ffi: no larsal-sync with default features or any feature but sync and test-seams; present with sync; net,sync links no larsal-server; build-core.sh's release core is net,sync and only its debug line names test-seams; repro-build.sh names no sync"
echo "text match only for the two scripts: it cannot see a feature assembled at run time, an environment variable or wrapper, another script, or Cargo config"
echo "check-sync-link: PASS"
