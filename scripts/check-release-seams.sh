#!/usr/bin/env bash
# E25-S6 (F-710, LD-673): no product build carries a test-only crypto seam,
# checked on the core that ships, which this check never changes (round 2,
# R2-1).
#
#   scripts/check-release-seams.sh                  the core with build-core.sh's
#                                                   release features
#   scripts/check-release-seams.sh --core [ARG]...  the core with exactly these
#                                                   cargo arguments, the ones
#                                                   its caller built it with
#                                                   (scripts/repro-build.sh
#                                                   passes its own: none under
#                                                   --no-net)
#
# It runs cargo for the core with those arguments only, then for the `larsal`
# tool, each in its own run as scripts/repro-build.sh does, and reads cargo's
# artifact records: larsal-crypto must be built without `test-kem-secret` and
# `test-p256-key` in both. After the caller's own builds cargo finds both
# fresh, so target/release/liblarsal_ffi.a must keep the SHA-256 it had
# before: had this check rebuilt it, the core that ships would not be the one
# checked. Then a byte search of that archive, every member as stored (LLVM
# bitcode included, whose members plain nm skips), must find no
# `kem_shared_secret`, while it finds the mangled path of larsal-crypto's
# `pq::check_public`, which every core links (larsal-files reads recipients
# with it), so the search is not blind. A core given --core with no
# arguments (--no-net: SN-05, F-093), or whose larsal-ffi is built without
# `net`, must hold no symbol of the network or sync crates, whatever
# larsal-ffi's default features: no `6rustls`, `4ureq` or `11larsal_sync`,
# their mangled path parts (the bare word rustls is in every core's crate
# list). The `larsal` tool is stripped: for it the artifact record is the
# check. PASS names the archive's SHA-256.
set -euo pipefail
cd -P "$(dirname "$0")/.."
command -v cargo >/dev/null || . "$HOME/.cargo/env"
target=${CARGO_TARGET_DIR:-target}
archive=$target/release/liblarsal_ffi.a
if [ "${1-}" = --core ]; then
  shift
  core_args=("$@")
  [ -f "$archive" ] || { echo "check-release-seams: --core: no $archive, the caller's core" >&2; exit 2; }
else
  [ "$#" -eq 0 ] || { echo "check-release-seams: unknown argument $1 (only --core [ARG]...)" >&2; exit 2; }
  read -r -a core_args <<<"$(sed -n 's/^release_features=(\(.*\))$/\1/p' scripts/build-core.sh)"
  [ "${#core_args[@]}" -gt 0 ] || { echo "check-release-seams: scripts/build-core.sh has no release_features line" >&2; exit 2; }
fi
before=none
[ ! -f "$archive" ] || before=$(shasum -a 256 "$archive" | cut -c1-64)
records=$(mktemp -d "${TMPDIR:-/tmp}/check-release-seams.XXXXXX")
trap 'rm -rf "$records"' EXIT
cargo build --release --offline --locked -p larsal-ffi ${core_args[@]+"${core_args[@]}"} \
  --message-format=json >"$records/core.jsonl"
cargo build --release --offline --locked -p larsal-cli --message-format=json >"$records/tool.jsonl"
python3 -I - "$records/core.jsonl" "$records/tool.jsonl" "$archive" "$before" "${#core_args[@]}" <<'PYTHON'
import hashlib
import json
import sys

core, tool, archive, before, args = sys.argv[1:6]
SEAMS = {'test-kem-secret', 'test-p256-key'}
CONTROL = b'13larsal_crypto2pq12check_public'
NET = ('6rustls', '4ureq', '11larsal_sync')
bad = []
ffi = []
for what, path in (('the core', core), ('the larsal tool', tool)):
    with open(path) as f:
        records = [json.loads(line) for line in f if line.startswith('{')]
    built = [r for r in records if r.get('reason') == 'compiler-artifact']
    crypto = [r for r in built if r['target']['name'] == 'larsal_crypto']
    if not crypto:
        bad.append(f'{what}: no artifact record of larsal-crypto, so this check reads nothing')
    for r in crypto:
        features = sorted(r['features'])
        print(f'{what}: larsal-crypto built with features {features}')
        if SEAMS & set(features):
            bad.append(f'{what}: larsal-crypto has {sorted(SEAMS & set(features))}')
    if what == 'the core':
        ffi = [sorted(r['features']) for r in built if r['target']['name'] == 'larsal_ffi']
        print(f'the core: larsal-ffi built with features {ffi}')
        if len(ffi) != 1:
            bad.append('the core: not one artifact record of larsal-ffi')
with open(archive, 'rb') as f:
    data = f.read()
sha = hashlib.sha256(data).hexdigest()
if before not in ('none', sha):
    bad.append(f'{archive} changed under this check (it was {before}): the check built another core')
seam, control = data.count(b'kem_shared_secret'), data.count(CONTROL)
print(f'{archive}: {len(data)} bytes, kem_shared_secret {seam} times, pq::check_public {control} times')
if seam:
    bad.append('the core names kem_shared_secret')
if not control:
    bad.append('the core names no pq::check_public, so the byte search reads nothing')
if args == '0' or (len(ffi) == 1 and 'net' not in ffi[0]):
    net = {name: data.count(name.encode()) for name in NET}
    print(f'{archive}: a core without net, network and sync symbols {net}')
    if any(net.values()):
        bad.append('a core built without net holds network or sync code')
for line in bad:
    print(line)
print('check-release-seams:', 'FAIL' if bad else 'PASS', archive, 'sha256', sha)
sys.exit(1 if bad else 0)
PYTHON
