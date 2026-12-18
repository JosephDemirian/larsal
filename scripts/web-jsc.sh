#!/usr/bin/env bash
# E20-S3 (B27; WEB-01 T03, T25, T26, LD-864): larsal-web under macOS's jsc,
# offline, with demo data only. Builds vault.wasm for wasm32-unknown-unknown
# with the private sysroot (LD-428: the wasm32 rust-std of the pinned
# toolchain, never under ~/.rustup), writes the demo fixtures natively, and
# runs crates/larsal-web/tests/jsc/harness.js. Everything goes to
# $CARGO_TARGET_DIR/tmp/web-jsc (default target/tmp/web-jsc).
#
#   LARSAL_WASM_SYSROOT=<sysroot> scripts/web-jsc.sh build
#       release.wasm (vault.wasm: exactly WEB-01.3's exports), selftest.wasm
#       and selftest-debug.wasm (the jsc build: feature `selftest`), and
#       selftest-192m.wasm (R2-2: WEB-01 T10's test build, the jsc build
#       linked with a 192 MiB memory maximum, --max-memory=201326592). The
#       sysroot reaches only the wasm target's rustc: it goes in through
#       target.wasm32-unknown-unknown.rustflags, which no host build script
#       or proc macro sees.
#   scripts/web-jsc.sh fixtures         the native fixture writer (larsal-web
#       tests/web_open.rs, ignored in cargo test); LARSAL_WEB_SWEEP=1 adds the
#       1 GiB and 4 GiB vaults of the ceiling sweep.
#   scripts/web-jsc.sh abi              release.wasm's imports and exports
#   scripts/web-jsc.sh signin           E20-S7's operations on release.wasm:
#       both adds, the later visits, every refusal, the memory after each
#       call; then the native check of the two signatures it made
#   scripts/web-jsc.sh browse           E20-S8b's operations on release.wasm
#       against the native ones, call by call, and what they leave in memory
#   scripts/web-jsc.sh edit             E20-S10's operations on release.wasm:
#       one visit that changes a vault, call by call, what it leaves in
#       memory, its times; then the native check of the files it sealed
#   scripts/web-jsc.sh selftest [work]  the jsc build's checks; [work] is the
#       path of a file that holds the JSON of the work's stack depths, from a
#       copy built without the wipe (T25: the `nowipe` mode on that copy
#       prints that JSON as its WORK line)
#   scripts/web-jsc.sh t10cap           R2-2's T10 case on selftest-192m.wasm,
#       E20-S7's account_unlock without its memory, and E20-S10's steps with
#       less and less of it
#   scripts/web-jsc.sh kat|listing|random|t25|nowipe|sweep <names>|time <runs>
# LARSAL_WEB_WASM picks another wasm file (the debug build, a private copy).
# Each jsc mode prints its checks and ends with RESULT PASS or RESULT FAIL;
# the script fails unless it reads RESULT PASS. signin and edit print
# RESULT PASS once more after their native check, as their last line, only
# when that check passed too.
#
# The build also names this script as the wasm linker. rustc exports every
# #[no_mangle] function of a cdylib, so getrandom's custom backend function
# (B16) would be an export of vault.wasm beside WEB-01.3's; called as the
# linker (`-flavor wasm ...`), the script drops that one `--export` and runs
# the toolchain's rust-lld, which rustc puts first on PATH. The function stays
# in the module, called only from inside it.
set -euo pipefail
if [ "${1:-}" = -flavor ]; then
  args=()
  while [ $# -gt 0 ]; do
    case $1 in
      --export) [ "${2:-}" = __getrandom_v03_custom ] && { shift 2; continue; } ;;
      --export=__getrandom_v03_custom) shift; continue ;;
    esac
    args+=("$1")
    shift
  done
  exec rust-lld "${args[@]}"
fi
cd -P "$(dirname "$0")/.."
target=${CARGO_TARGET_DIR:-target}
out=$target/tmp/web-jsc
fixtures=$out/fixtures
jsc=/System/Library/Frameworks/JavaScriptCore.framework/Versions/Current/Helpers/jsc
mkdir -p "$out" "$fixtures"

# One wasm build: $1 cargo profile (release or dev), $2 features ("" or
# selftest), $3 the copy's name, then rustc flags for larsal-web's own
# compile and link only (after cargo's --; the dependencies are unchanged).
wasm() {
  local sysroot=${LARSAL_WASM_SYSROOT:?set LARSAL_WASM_SYSROOT to the private wasm32 sysroot}
  local features=() dir=debug
  [ -n "$2" ] && features=(--features "$2")
  [ "$1" = release ] && dir=release
  cargo rustc --offline --locked -j 3 -p larsal-web --lib --profile "$1" \
    --target wasm32-unknown-unknown --crate-type cdylib ${features[@]+"${features[@]}"} \
    --config "target.wasm32-unknown-unknown.rustflags=[\"--sysroot\", \"$sysroot\"]" \
    --config "target.wasm32-unknown-unknown.linker=\"$PWD/scripts/web-jsc.sh\"" \
    -- "${@:4}"
  cp "$target/wasm32-unknown-unknown/$dir/larsal_web.wasm" "$out/$3.wasm"
  echo "$3.wasm $(wc -c <"$out/$3.wasm" | tr -d ' ') bytes, SHA-256 $(shasum -a 256 "$out/$3.wasm" | cut -d' ' -f1)"
}

run_jsc() {
  local mode=$1 wasm=$2 log
  shift 2
  # The zone of the browse fixtures, which the zone_offset import reads.
  log=$(TZ=Europe/Berlin "$jsc" crates/larsal-web/tests/jsc/harness.js -- "$mode" "$wasm" "$fixtures" "$PWD" "$@" 2>&1) || true
  printf '%s\n' "$log"
  [ "$(printf '%s\n' "$log" | tail -n 1)" = "RESULT PASS" ]
}

# One ignored test of larsal-web's tests/web_open.rs, natively.
native() {
  local bin
  bin=$(cargo test --offline --locked -j 3 -p larsal-web --test web_open --no-run 2>&1 |
    sed -n 's/.*Executable tests\/web_open.rs (\(.*\))$/\1/p')
  [ -x "$bin" ] || { echo "web-jsc: no web_open test program"; exit 1; }
  LARSAL_WEB_FIXTURES=$fixtures "$bin" --ignored --exact "$1" --test-threads 1 --nocapture
}

case ${1:-} in
  build)
    wasm release "" release
    wasm release selftest selftest
    wasm release selftest selftest-192m -C link-arg=--max-memory=201326592
    wasm dev selftest selftest-debug
    ;;
  fixtures)
    native e20_s3_jsc_fixtures
    native e20_s7_jsc_fixtures
    native e20_s8b_jsc_fixtures
    native e20_s10_jsc_fixtures
    ;;
  abi) run_jsc abi "${LARSAL_WEB_WASM:-$out/release.wasm}" ;;
  signin)
    run_jsc signin "${LARSAL_WEB_WASM:-$out/release.wasm}" | tee "$out/signin.log"
    sed -n 's/^SIGNED //p' "$out/signin.log" >"$fixtures/signed.json"
    native e20_s7_jsc_signatures
    echo "RESULT PASS"
    ;;
  browse) run_jsc browse "${LARSAL_WEB_WASM:-$out/release.wasm}" ;;
  edit)
    run_jsc edit "${LARSAL_WEB_WASM:-$out/release.wasm}" | tee "$out/edit.log" | sed 's/^\(SEALED .\{60\}\).*/\1.../'
    sed -n 's/^SEALED //p' "$out/edit.log" >"$fixtures/sealed.json"
    native e20_s10_jsc_files
    echo "RESULT PASS"
    ;;
  t10cap) run_jsc t10cap "${LARSAL_WEB_WASM:-$out/selftest-192m.wasm}" ;;
  selftest | kat | listing | random | t25 | nowipe | sweep | time)
    mode=$1
    shift
    run_jsc "$mode" "${LARSAL_WEB_WASM:-$out/selftest.wasm}" "$@"
    ;;
  *)
    sed -n '2,48p' "$0"
    exit 2
    ;;
esac
