#!/usr/bin/env bash
# Bill of materials and third-party notices (E14-S4, E14-S2, LD-222).
# Lists every crate that ships in the `larsal` tool and in Larsal.app (linked
# code, plus proc macros and the Swift generator, whose output ships; not
# what only runs at build time) from Cargo.lock and the crates' own files.
# Written to the release folder (default ${CARGO_TARGET_DIR:-target}/repro,
# as scripts/repro-build.sh), never kept in the tree: the notices carry each
# crate's copyright lines word for word, outside product names included.
#
#   sbom.cdx.json            CycloneDX 1.6: versions, licenses, Cargo.lock
#                            checksums, patched copies marked
#   THIRD-PARTY-NOTICES.md   every license text, each once
#   rust-std-COPYRIGHT.html  the Rust standard library's notices
#
# scripts/licenses/ holds the standard texts for crates that publish none.
# Larsal's own license is in LICENSE (E14-S2); the built-in word
# list's attribution is larsal-core's wordlist.rs ATTRIBUTION, read from there.
# The Public Suffix List larsal-browser compiles in is listed with its MPL-2.0
# text (vendor/public-suffix-list/, LD-322 (7)).
# scripts/build-core.sh puts the three files in Larsal.app (E14-S2).
#
#   scripts/make-sbom.sh [folder]
#   scripts/make-sbom.sh --server <target> <folder>
#
# --server (E19-S1) lists what Larsal's server ships instead: every crate in
# larsal-server built for <target>, without and with `teams` once the crate has
# that feature, and in the web vault's vault.wasm, which it serves; with the C
# code they bring (SQLite; on Linux the musl C library, linked in whole, and
# LLVM's runtime). For Linux, LARSAL_LINUX_SYSROOT names the folder
# scripts/repro-build.sh unpacked musl into (its `musl` folder).
set -euo pipefail
cd "$(dirname "$0")/.."
server=
if [ "${1:-}" = --server ]; then
  [ $# -eq 3 ] || { echo "make-sbom: --server takes a target and a folder" >&2; exit 2; }
  server=$2; shift 2
fi
command -v cargo >/dev/null || . "$HOME/.cargo/env"
# The same fixed time as scripts/repro-build.sh, so the files are reproducible.
export SOURCE_DATE_EPOCH=${SOURCE_DATE_EPOCH:-1793232000}
out=${1:-${CARGO_TARGET_DIR:-target}/repro}
mkdir -p "$out"
tmp=$(mktemp -d "${TMPDIR:-/tmp}/larsal-sbom.XXXXXX") || exit 1
trap 'rm -rf "$tmp"' EXIT
tree() { cargo tree --offline --locked -e normal --target "$1" --prefix depth -f '{p}' "${@:2}"; }
if [ -n "$server" ]; then
  tree "$server" -p larsal-server >"$tmp/larsal-server.txt"
  ! grep -q '^teams = ' crates/larsal-server/Cargo.toml ||
    tree "$server" -p larsal-server --features teams >"$tmp/larsal-server with teams.txt"
  tree wasm32-unknown-unknown -p larsal-web >"$tmp/web vault.txt"
else
  tree aarch64-apple-darwin -p larsal-cli >"$tmp/larsal.txt"
  tree aarch64-apple-darwin -p larsal-ffi --features net,sync >"$tmp/Larsal.app.txt"
fi
cargo metadata --offline --locked --all-features --format-version 1 --filter-platform "${server:-aarch64-apple-darwin}" >"$tmp/meta.json"
python3 -I - "$tmp" "$out" "$(rustc --print sysroot)" "$(rustc --version)" "$server" "$(rustc -vV | sed -n 's/^LLVM version: //p')" <<'PY'
import datetime, json, os, re, shutil, sys

tmp, out, sysroot, rustc, server, llvm = sys.argv[1:]
root = os.getcwd()
meta = json.load(open(f"{tmp}/meta.json"))
pkgs = {(p["name"], p["version"]): p for p in meta["packages"]}
members = set(meta["workspace_members"])
license_name = open("LICENSE").readline().strip()
if not license_name:
    raise SystemExit("make-sbom: LICENSE has no license name")
own_license = [{"license": {"name": license_name}}]
version = {n: v for n, v in pkgs}  # for Larsal's own crates, one version each
lock = {}
for b in open("Cargo.lock").read().split("[[package]]"):
    m, c = re.search(r'name = "([^"]+)"\nversion = "([^"]+)"', b), re.search(r'checksum = "(\w+)"', b)
    if m and c:
        lock[m.groups()] = c.group(1)

# cargo tree --prefix depth: "<depth><name> v<version>[ (path|proc-macro)][ (*)]".
ships, edges = {}, set()
prods = sorted(f[:-4] for f in os.listdir(tmp) if f.endswith(".txt"))
for prod in prods:
    kids, macros, stack, todo = {}, set(), [], []
    for line in open(f"{tmp}/{prod}.txt"):
        d, name, ver, rest = re.match(r"(\d+)(\S+) v(\S+)(.*)", line).groups()
        node = (name, ver)
        del stack[int(d):]
        kids.setdefault(stack[-1], set()).add(node) if stack else todo.append(node)
        stack.append(node)
        if "(proc-macro)" in rest:
            macros.add(node)
    seen = set()
    while todo:  # a proc macro ships its output, not its own dependencies
        n = todo.pop()
        if n not in seen:
            seen.add(n)
            if n not in macros:
                todo += kids.get(n, [])
                edges |= {(n, k) for k in kids.get(n, [])}
    if prod == "Larsal.app":  # its Swift glue comes from uniffi_bindgen's templates
        seen |= {k for k in pkgs if k[0] == "uniffi_bindgen"}
    for n in seen:
        ships.setdefault(n, set()).add(prod)

# Patched copies: [patch.crates-io] in Cargo.toml, with the comment above each.
patch, notes = {}, []
for line in open("Cargo.toml").read().split("\n"):
    m = re.match(r'([\w-]+) = \{ path = "(vendor/[^"]+)" \}', line)
    if line.startswith("#"):
        notes.append(line.lstrip("# "))
    elif m:
        patch[m.group(1)], notes = (m.group(2), " ".join(notes)), []
    elif line != "[patch.crates-io]":
        notes = []

spdx = lambda e: re.sub(r"\s*/\s*", " OR ", e)  # the old "MIT/Apache-2.0" form
norm = lambda t: "\n".join(l.rstrip() for l in t.replace("\r\n", "\n").strip().split("\n"))
pat = re.compile(r"(licen[cs]e|copying|notice|unlicense|copyright|authors)", re.I)
std_texts = {"MIT": "scripts/licenses/MIT.txt", "MPL-2.0": "scripts/licenses/MPL-2.0.txt"}

comps, texts, rows, missing = [], {}, [], []
for key in sorted(ships, key=lambda k: (k[0].lower(), k)):
    (name, ver), p, used = key, pkgs[key], ", ".join(sorted(ships[key]))
    d = os.path.dirname(p["manifest_path"])
    # Patched copies come from [patch.crates-io]; a plain copy made by source
    # replacement (cargo vendor, LD-221) keeps its crates.io source and checksum.
    vendored = name in patch and os.path.relpath(d, root) == patch[name][0]
    c = {"type": "library", "bom-ref": f"{name}@{ver}", "name": name, "version": ver, "scope": "required",
         "properties": [{"name": "larsal:ships-in", "value": used}]}
    comps.append(c)
    if p["id"] in members:
        if p["license"] is not None or not p["license_file"] or os.path.realpath(os.path.join(d, p["license_file"])) != os.path.realpath("LICENSE"):
            raise SystemExit(f"make-sbom: {name} {ver}: workspace must use only the root license_file")
        c["licenses"] = own_license
        continue  # Larsal's own crates use LICENSE, not third-party notices.
    if not p["license"]:
        raise SystemExit(f"make-sbom: {name} {ver}: third-party SPDX license is missing")
    lic = spdx(p["license"])
    c["licenses"] = [{"expression": lic}]
    if p["authors"]:
        c["authors"] = [{"name": a} for a in p["authors"]]
    if p.get("repository"):
        c["externalReferences"] = [{"type": "vcs", "url": p["repository"]}]
    if vendored:
        path, why = patch[name]
        c["pedigree"] = {"ancestors": [{"type": "library", "name": name, "version": ver, "purl": f"pkg:cargo/{name}@{ver}"}],
                         "patches": [{"type": "unofficial"}], "notes": f"{path}: {why}"}
        src = f"Larsal's patched copy, `{path}`"
    else:
        c["purl"], c["hashes"] = f"pkg:cargo/{name}@{ver}", [{"alg": "SHA-256", "content": lock[key]}]
        src = "crates.io"
    rows.append(f"| {name} | {ver} | {lic} | {used} | {src} |")
    # For the server also those of the code a crate carries in deeper folders (ring's fiat-crypto and once_cell).
    files = sorted(os.path.relpath(f"{q}/{f}", d) for q, _, fs in os.walk(d) for f in fs
                   if pat.match(f) and (q == d or server and not f.endswith(".rs")))
    for f in files:
        texts.setdefault(norm(open(f"{d}/{f}", errors="replace").read()), []).append(f"{name} {ver} ({f})")
    if all(f.lower().startswith("authors") for f in files if "/" not in f):  # the standard text of the first license in the expression that has one here
        std = next(l for l in re.findall(r"[\w.-]+", lic) if l in std_texts)
        texts.setdefault(norm(open(std_texts[std]).read()), []).append(f"{name} {ver} (standard {std} text)")
        missing.append(f"| {name} {ver} | {lic} | {std}; authors: {', '.join(p['authors']) or 'not listed'};"
                       f" source: {p.get('repository') or 'crates.io'} |")

std_ver = rustc.split()[1]
comps.append({"type": "library", "bom-ref": f"rust-std@{std_ver}", "name": "Rust standard library", "version": std_ver,
              "scope": "required", "licenses": [{"expression": "MIT OR Apache-2.0"}],
              "properties": [{"name": "larsal:ships-in", "value": ", ".join(prods)}, {"name": "larsal:rustc", "value": rustc}]})
rows.append(f"| Rust standard library | {std_ver} | MIT OR Apache-2.0, its parts in `rust-std-COPYRIGHT.html` | {', '.join(prods)} | the Rust toolchain |")
shutil.copyfile(f"{sysroot}/share/doc/rust/COPYRIGHT-library.html", f"{out}/rust-std-COPYRIGHT.html")

# The C code the server links beside its crates: name, version, SPDX licence, source, licence text.
c_code = []
if server:
    sq = pkgs[next(k for k in ships if k[0] == "libsqlite3-sys")]["manifest_path"].replace("Cargo.toml", "sqlite3/sqlite3.h")
    head = open(sq).read()
    c_code.append(("SQLite", re.search(r'SQLITE_VERSION +"([\d.]+)"', head).group(1), "blessing",
                   "the copy in libsqlite3-sys, `sqlite3/sqlite3.c`", re.search(r"/\*\n(.*?)\n\*{20}", head, re.S).group(1)))
if "-linux-musl" in server:
    musl = os.environ["LARSAL_LINUX_SYSROOT"] + "/musl"
    c_code.append(("musl", open(f"{musl}/VERSION").read().strip(), "MIT", "the Rust toolchain's `libc.a`", open(f"{musl}/COPYRIGHT").read()))
    c_code.append(("LLVM-runtime", llvm, "Apache-2.0 WITH LLVM-exception", "the Rust toolchain's `libunwind.a`, `crtbegin*.o` and `crtend*.o`; on ARM also the atomics in `libcompiler_builtins`",
                   "\n\n".join(open(f"{sysroot}/share/doc/rust/licenses/{n}.txt").read() for n in ("Apache-2.0", "LLVM-exception"))))
for name, ver, lic, src, text in c_code:
    used = ", ".join(p for p in prods if p != "web vault")
    comps.append({"type": "library", "bom-ref": f"{name}@{ver}", "name": name, "version": ver, "scope": "required",
                  "licenses": [{"expression": lic}], "properties": [{"name": "larsal:ships-in", "value": used}]})
    rows.append(f"| {name} (C code) | {ver} | {lic} | {used} | {src} |")
    texts.setdefault(norm(text), []).append(f"{name} {ver}")

# The Public Suffix List compiled into larsal-browser (INT-03.19, LD-322 (7)):
# MPL-2.0 data, shipped unchanged; its source form is the file at its commit.
psl_ver = version.get("larsal-browser")
psl_ships = ", ".join(sorted(ships.get(("larsal-browser", psl_ver), set())))
psl_commit = re.search(r"Commit:\s+([0-9a-f]{40})", open("vendor/public-suffix-list/SOURCE.txt").read()).group(1)
if psl_ships:
    comps.append({"type": "data", "bom-ref": f"public-suffix-list@{psl_commit}", "name": "Public Suffix List",
                  "version": psl_commit, "scope": "required", "licenses": [{"expression": "MPL-2.0"}],
                  "properties": [{"name": "larsal:ships-in", "value": psl_ships},
                                 {"name": "larsal:source", "value": "vendor/public-suffix-list/public_suffix_list.dat"}]})
    rows.append(f"| Public Suffix List (data) | {psl_commit[:12]} | MPL-2.0 | {psl_ships} | "
                "https://github.com/publicsuffix/list, `vendor/public-suffix-list/` |")
    texts.setdefault(norm(open("vendor/public-suffix-list/LICENSE").read()), []).append(
        f"Public Suffix List {psl_commit[:12]} (vendor/public-suffix-list/LICENSE)")

if server:
    app, app_ver, roots = "Larsal server", version["larsal-server"], ("larsal-server", "larsal-web")
    about = f"larsal-server for {server} and the web vault it serves"
    intro = "Larsal's server and the web vault it serves ship"
else:
    app, app_ver, roots = "Larsal", version["larsal-ffi"], ("larsal-cli", "larsal-ffi")
    about = "Larsal.app and the larsal command line tool, macOS arm64"
    intro = "Larsal and the `larsal` command line tool ship"
app_ref = f"{app.replace(' ', '-')}@{app_ver}"
deps = {app_ref: {f"{r}@{version[r]}" for r in roots} | {f"rust-std@{std_ver}"} | {f"{c[0]}@{c[1]}" for c in c_code}}
for a, b in edges:
    deps.setdefault(f"{a[0]}@{a[1]}", set()).add(f"{b[0]}@{b[1]}")
if psl_ships:
    deps.setdefault(f"larsal-browser@{psl_ver}", set()).add(f"public-suffix-list@{psl_commit}")
ts = datetime.datetime.fromtimestamp(int(os.environ["SOURCE_DATE_EPOCH"]), datetime.timezone.utc)
bom = {"bomFormat": "CycloneDX", "specVersion": "1.6", "version": 1,
       "metadata": {"timestamp": ts.strftime("%Y-%m-%dT%H:%M:%SZ"), "lifecycles": [{"phase": "build"}],
                    "tools": {"components": [{"type": "application", "name": "scripts/make-sbom.sh"}]},
                    "component": {"type": "application", "bom-ref": app_ref, "name": app, "version": app_ver,
                                  "licenses": own_license, "description": about}},
       "components": comps,
       "dependencies": [{"ref": r, "dependsOn": sorted(v)} for r, v in sorted(deps.items())]}
with open(f"{out}/sbom.cdx.json", "w") as f:
    json.dump(bom, f, indent=1, sort_keys=True)
    f.write("\n")

md = ["# Third-party notices", "",
       f"{intro} the third-party software below. This file is made by "
       "`scripts/make-sbom.sh` from `Cargo.lock` and the crates' own license files; do not edit it by hand. "
       f"The same list with checksums is `sbom.cdx.json`. Larsal itself is under {license_name}; its text is `LICENSE`, "
       f"beside this file{'' if server else ' in Larsal.app'}.", "",
       "| Crate | Version | License | Ships in | Source |", "|---|---|---|---|---|", *rows, ""]
words = re.search(r'pub const ATTRIBUTION: &str =\s*"([^"]+)";', open("crates/larsal-core/src/generator/wordlist.rs").read())
if missing:
    md += ["These crates publish no license file; the standard text of the license Larsal uses them under is below.", "",
            "| Crate | License | Text used |", "|---|---|---|", *missing, ""]
if not server:
    md += ["## Built-in word list", "", "Compiled into Larsal.app and `larsal` (larsal-core `generator/wordlist.rs`).", "", words.group(1), ""]
if psl_ships:
    md += ["## Public Suffix List", "",
           f"Compiled into {psl_ships} (larsal-browser `psl.rs`): `public_suffix_list.dat` of "
           f"https://github.com/publicsuffix/list at commit {psl_commit}, unchanged, under the Mozilla Public License 2.0 "
           "(its text is below). That file at that commit is its source form.", ""]
md += ["## License texts", "", "Each text once, after the crates that ship it.", ""]
for i, (t, who) in enumerate(sorted(texts.items(), key=lambda kv: kv[1][0].lower()), 1):
    md += [f"### Text {i}", "", "Used by: " + "; ".join(who) + ".", "", "````text", t, "````", ""]
open(f"{out}/THIRD-PARTY-NOTICES.md", "w").write("\n".join(md))
print(f"make-sbom: {len(comps)} components, {len(texts)} license texts, {len(missing)} crates without a license file")
PY
