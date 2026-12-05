#!/usr/bin/env bash
# E16-S9 round 2 (C1-01, SN-05): larsal-ffi exports the same surface in every
# build, so the app's Swift files build over each core: no features (the core of
# scripts/build-core.sh --no-net), net,sync (its release core) and
# net,sync,test-seams (its debug core). For each, larsal-ffi as a static library
# and, in library mode as build-core.sh makes them, its Swift file and its C
# header and module map. Fails when any build or bindgen step fails, when a
# build gives no sync export (the read would be empty), or when the three
# differ once comments are taken out: every name, type and checksum function
# counts. In its own target folder, so it never changes a core build-core.sh
# made.
#
#   scripts/check-ffi-surface.sh
set -euo pipefail
cd -P "$(dirname "$0")/.."
command -v cargo >/dev/null || . "$HOME/.cargo/env"
red() {
  echo "$1"
  echo "check-ffi-surface: FAIL"
  exit 1
}
target=${CARGO_TARGET_DIR:-target}/ffi-surface
out=$target/surface
rm -rf "$out"
mkdir -p "$out"
CARGO_TARGET_DIR=$target cargo build --offline --locked -p uniffi-bindgen ||
  red "uniffi-bindgen did not build"
bindgen=$target/debug/uniffi-bindgen-swift
lib=$target/debug/liblarsal_ffi.a
# Comments out: // lines and /* */ blocks (the generated docs), then blank lines.
bare() {
  awk '
    inblock { if ($0 ~ /\*\//) inblock = 0; next }
    /^[[:space:]]*\/\*/ { if ($0 !~ /\*\//) inblock = 1; next }
    /^[[:space:]]*\/\// { next }
    /^[[:space:]]*$/ { next }
    { print }
  ' "$1"
}
builds=(none net,sync net,sync,test-seams)
for build in "${builds[@]}"; do
  features=()
  [ "$build" = none ] || features=(--features "$build")
  CARGO_TARGET_DIR=$target cargo build --offline --locked -p larsal-ffi ${features[@]+"${features[@]}"} ||
    red "larsal-ffi did not build with: $build"
  dir=$out/$build
  mkdir -p "$dir/Swift" "$dir/include"
  "$bindgen" --swift-sources "$lib" "$dir/Swift" || red "no Swift file for: $build"
  "$bindgen" --headers --modulemap --module-name LarsalFFI \
    --modulemap-filename module.modulemap "$lib" "$dir/include" || red "no C header for: $build"
  swift=$(ls "$dir"/Swift/*.swift 2>/dev/null | head -n 1)
  [ -n "$swift" ] || red "no Swift file for: $build"
  grep -q 'func syncTick(' "$swift" || red "the Swift file of $build has no syncTick"
  grep -q 'func coreHasSync(' "$swift" || red "the Swift file of $build has no coreHasSync"
  for f in "$dir"/Swift/* "$dir"/include/*; do
    bare "$f" > "$f.bare"
  done
done
fail=0
for build in net,sync net,sync,test-seams; do
  for f in "$out/none"/Swift/*.bare "$out/none"/include/*.bare; do
    other=$out/$build/${f#"$out/none/"}
    if ! cmp -s "$f" "$other"; then
      echo "$(basename "${f%.bare}") differs between no features and $build:"
      diff "$f" "$other" | head -n 20 || true
      fail=1
    fi
  done
done
[ "$fail" = 0 ] || red "larsal-ffi's exported surface differs between builds"
echo "check-ffi-surface: PASS (no features, net,sync and net,sync,test-seams export the same surface)"
