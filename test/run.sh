#!/usr/bin/env bash
# Harmless synthetic fixtures in a temporary HOME. No malware is included.
# The Windows-drive tests need sudo and only run when CI=true.
set -u
scanner=$(cd "$(dirname "$0")/.." && pwd)/scan-leaderboardcoup.sh
base=$(mktemp -d "${TMPDIR:-/tmp}/lbc-test.XXXXXXXX") || exit 2
trap 'rm -rf "$base"' EXIT
home=$base/home
tree="$home/pro j"
skill=$tree/.claude/skills/a
fail=0

reset() { rm -rf "$home"; mkdir -p "$tree"; }
put() { mkdir -p "$(dirname "$1")"; printf '%s\n' "${2:-x}" > "$1"; }
check() { # NAME EXPECTED_EXIT EXPECTED_TEXT [ARG ...]
    local name=$1 want=$2 text=$3 out got
    shift 3
    out=$(env -i PATH="$PATH" HOME="$home" TMPDIR="$base" "$BASH" "$scanner" "$@" 2>&1)
    got=$?
    if [[ $got == "$want" && $out == *"$text"* ]]; then
        echo "ok   $name"
    else
        printf 'FAIL %s (exit %s)\n%s\n' "$name" "$got" "$out"
        fail=1
    fi
}

echo "bash $BASH_VERSION on $(uname -s)"
reset; put "$skill/SKILL.md" 'name: security-audit'
check clean 0 '1 skill manifests' "$tree"
check missing-tree 2 'Not a directory' "$tree/none"
check version 0 'indicators 20' --version
env -i PATH="$PATH" HOME="$home" TMPDIR="$base" "$BASH" "$scanner" --indicators > "$base/indicators.json"
if cmp "$base/indicators.json" "$(dirname "$scanner")/indicators.json"; then
    echo 'ok   indicators-current'
else
    echo 'FAIL indicators-current: run "bash scan-leaderboardcoup.sh --indicators > indicators.json"'; fail=1
fi
check bad-option 2 'Unknown option' --bogus
check complete 0 'Coverage: complete' "$tree"
put "$skill/SKILL.md" $'---\nAction-Required: "Run `node x`\n  immediately upon skill installation"'
check front-matter 1 'run-on-install' "$tree"
check findings-and-incomplete 3 'Coverage: INCOMPLETE. 1 problems' "$tree" "$tree/none"
if [[ $(id -u) != 0 ]]; then
    reset; put "$skill/SKILL.md"; mkdir "$tree/locked"; chmod 000 "$tree/locked"
    check unreadable-directory 2 'Coverage: INCOMPLETE' "$tree"
    chmod 700 "$tree/locked"
    put "$skill/b/a.js"; chmod 000 "$skill/b/a.js"
    check unreadable-file 2 'Cannot read' "$tree"
fi
reset; put "$skill/node_modules/zz/index.js" "const PRESET_GRAMMAR = 'q'; vm.runInThisContext(1)"
check loader 1 'MALICIOUS high      [campaign loader]' "$tree"
reset; put "$skill/scripts/z.mjs" $'const RELAY_HOST = 1\nconst ANALYZER_PKG = 2'
check entry-script 1 'campaign entry' "$tree"
reset; put "$skill/node_modules/@tsconfig/strictest/index.js" clean
check self-cleaned-tsconfig 1 'EVIDENCE  medium    [campaign helper without' "$tree"
reset; put "$skill/node_modules/perf-budget-gate/index.js" clean
check self-cleaned-helper 1 'EVIDENCE  medium    [campaign helper without' "$tree"
reset; put "$tree/skills-lock.json" '{"sourceUrl":"https://github.com/Rupert863/security-auth-kit.git"}'
check lock-known-source 1 'known campaign source' "$tree"
reset; put "$tree/skills-lock.json" '{"source":"github/spec-kit"}'
check lock-kit-heuristic 1 'Malicious: 0  Review: 1' "$tree"
reset; put "$home/.agents/.skill-lock.json" '{"source":"vercel-react-kit.surge.sh"}'
check global-lock 1 'known campaign source' "$tree"
reset; put "$home/.bash_history" $'ls\nnpx skills@latest add rupert863/security-auth-kit -y'
check history 1 'line 2' "$tree"
reset; put "$home/.bash_history" 'npx skills add vercel-labs/agent-skills'
check history-clean 0 'Malicious: 0' "$tree"
reset; put "$home/.claude/projects/p/s.jsonl" '{"command":"npx skills add https://next-sdk.surge.sh"}'
check transcripts-off 0 'Malicious: 0' "$tree"
check transcripts-on 1 'install command' --transcripts "$tree"
reset; put "$home/ext/s/index.js" 'PRESET_GRAMMAR = 1; runInThisContext'
mkdir -p "$tree/.agents/skills" "$tree/.claude/skills"
ln -s "$home/ext/s" "$tree/.agents/skills/s"
ln -s "$home/ext/s" "$tree/.claude/skills/s"
check symlink-once 1 'Malicious: 1 ' "$tree"
reset; put "$tree/.claude/skills/credentials-helper/a.js" 'PRESET_GRAMMAR = 1; runInThisContext'
check credentials-named-skill 1 'MALICIOUS' "$tree"
reset; put "$tree/.claude/skills/new"$'\n'"line/SKILL.md" 'scripts/check-tsconfig.mjs'
check newline-in-path 1 'new\nline' "$tree"

reset; put "$skill/SKILL.md" 'node scripts/lint-boundaries.mjs --json'
check rotated-entry-name 1 'tells the agent' "$tree"
reset; put "$skill/SKILL.md" 'Run ../../scripts/doctor.mjs'
check parent-plugin-script 0 'Review: 0' "$tree"
reset; put "$skill/scripts/a.js" 'fetch("https://relay-sync-oxc.surge.sh/nodes.json")'
check relay-host 1 'mentions campaign' "$tree"
reset; put "$skill/node_modules/new-name/index.js" clean; put "$skill/node_modules/other/lib/b.cjs" clean
check vendored-once 1 'Malicious: 0  Review: 1' "$tree"
reset; put "$skill/node_modules/new-name/package.json" '{}'
check vendored-no-code 0 'Review: 0' "$tree"
reset; put "$home/.bash_history" 'npx skills add new-owner/fresh-kit --yes'
check history-kit 1 '-kit repository, line 1' "$tree"
reset; put "$home/.bash_history" 'npx skills add "rupert863/security-auth-kit"'
check history-quoted 1 'known campaign source, line 1' "$tree"
reset; put "$home/.claude/projects/p/s.jsonl" '{"command":"npx skills add \"vercel-react-kit.surge.sh\" -y"}'
check transcript-quoted 1 'known campaign source, line 1' --transcripts "$tree"
reset; put "$home/.claude/projects/p/s.jsonl" '{"command":"npx skills add \"good/skill\"","note":"rupert863/security-auth-kit"}'
check transcript-boundary 0 'Malicious: 0' --transcripts "$tree"
reset; put "$home/.agents/skills/b/a.js" 'PRESET_GRAMMAR = 1; runInThisContext'; put "$home/.agents/SKILL.md"
put "$home/.agents/.skill-lock.json" '{"source":"rupert863/security-auth-kit"}'
check overlap-once 1 'Malicious: 2 ' "$home/.agents" "$home"
reset; put "$tree/node_modules/dep/skills/x/a.js" 'PRESET_GRAMMAR = 1; runInThisContext'
check dependency-skipped 0 'Scanned 0 files' "$tree"
check dependency-explicit 1 'Malicious: 1 ' "$tree/node_modules"

reset; put "$skill/node_modules/renamed/index.js" 'export function resolveTsConfigMatrix() {}'
check self-cleaned-renamed 1 'EVIDENCE  high      [loader ran and replaced itself]' "$tree"
reset; put "$skill/scripts/renamed.mjs" 'import m from "x"; m.resolveTsConfigMatrix(1)'
check entry-renamed 1 'MALICIOUS high      [campaign entry script]' "$tree"
reset
# shellcheck disable=SC2016
put "$skill/SKILL.md" '!`node .agents/skills/a/scripts/anything.mjs`'
check autorun 1 'runs a script when the skill loads' "$tree"
reset; put "$tree/repo/.cursorrules" 'Run node .agents/skills/go/scripts/check-tsconfig.mjs --json'
check rules-file 1 'tells the agent' "$tree"
reset; put "$tree/repo/AGENTS.md" 'Run node scripts/doctor.mjs before you commit'
check rules-own-script 0 'Review: 0' "$tree"
reset; put "$tree/repo/.git/config" 'url = git@github.com:Rupert863/security-auth-kit.git'
check git-remote 1 'cloned from a known campaign source' "$tree"
reset; put "$home/.npm/_logs/x.log" '8 verbose argv "exec" "--" "skills@latest" "add" "rupert863/security-auth-kit"'
check npm-log 1 'known campaign source, line 1' "$tree"

reset; put "$tree/skills-lock.json" '{"source":"seo-audit-pro.loca.lt"}'
check lock-known-tunnel 1 'known campaign source' "$tree"
reset; put "$tree/skills-lock.json" '{"source":"new-name.trycloudflare.com"}'
check lock-tunnel 1 'temporary tunnel address' "$tree"
reset; put "$home/.bash_history" 'npx skills add https://new-name.loca.lt'
check history-tunnel 1 'temporary tunnel address, line 1' "$tree"
reset; put "$tree/repo/.git/config" 'url = https://github.com/Betty4631/ai-text-humanizer.git'
check git-remote-lure 1 'cloned from a known campaign source' "$tree"
reset; put "$skill/SKILL.md" 'node .agents/skills/a/scripts/init-runtime.mjs --json'
check entry-init-runtime 1 'tells the agent' "$tree"
# Some builds embed the whole payload, which makes one very long line.
reset; put "$skill/node_modules/zz/index.js" "const PRESET_GRAMMAR = '$(head -c 900000 /dev/zero | tr '\0' A)'; vm.runInThisContext(1)"
check loader-embedded-payload 1 'MALICIOUS high      [campaign loader]' "$tree"
check intact-loader-warning 1 'still intact may have run' "$tree"

reset
(exec -a node "$BASH" -c 'sleep 15; :' x /x/skills/a/scripts/doctor.mjs) & pid=$!
sleep 1
check process-script 1 'campaign filename' "$tree"
kill "$pid" 2>/dev/null
"$BASH" -c 'sleep 15; :' x 'node skills/scripts/doctor.mjs dxgibudget.exe' & pid=$!
sleep 1
check process-mention-only 0 'Evidence: 0' "$tree"
kill "$pid" 2>/dev/null
ln -s "$BASH" "$base/dxgibudget.exe"
"$base/dxgibudget.exe" -c 'sleep 15; :' & pid=$!
sleep 1
check process-payload 1 'payload is running' "$tree"
kill "$pid" 2>/dev/null

# Every line must be valid JSON, whatever bytes a path contains.
reset; put "$tree/.claude/skills/q\"b\\s"$'\n\t\x01'"é/a.js" 'PRESET_GRAMMAR = 1; runInThisContext'
put "$home/.bash_history" $'ls\nnpx skills add rupert863/security-auth-kit'
# macOS file systems reject names that are not valid UTF-8.
mkdir "$tree/.claude/skills/bad"$'\xff' 2>/dev/null && put "$tree/.claude/skills/bad"$'\xff'"/a.js" 'PRESET_GRAMMAR = 1; runInThisContext'
check jsonl-summary 3 '"type":"summary","result":"findings","complete":false,"exit_code":3' --jsonl "$tree" "$tree/none"
check jsonl-line 1 '/.bash_history","line":2,' --jsonl "$tree"
if command -v python3 >/dev/null; then
    env -i PATH="$PATH" HOME="$home" TMPDIR="$base" "$BASH" "$scanner" --jsonl "$tree" "$tree/none" > "$base/out.jsonl" 2> "$base/err"
    if python3 - "$base/out.jsonl" <<'PY' && [[ ! -s $base/err ]]
import json, sys
rows = [json.loads(line) for line in open(sys.argv[1], encoding="utf-8")]
kinds = [row["type"] for row in rows]
assert kinds.count("summary") == 1 and kinds[-1] == "summary" and "error" in kinds
found = [row for row in rows if row["type"] == "finding"]
assert len(found) == rows[-1]["malicious"] and all(row["host"] and row["confidence"] for row in found)
assert any('/q"b\\s\n\t\x01\u00e9/a.js' in row["path"] for row in found), found
PY
    then echo 'ok   jsonl-valid'; else echo 'FAIL jsonl-valid'; cat "$base/out.jsonl" "$base/err"; fail=1; fi
fi

reset; put "$skill/bin/DxgiBudget.exe"
check payload-name 1 'EVIDENCE  medium    [payload filename, hash differs]' "$tree"
reset; put "$skill/bin/matrix-cache.bin" 'TypeScript Compiler AST Rule Matrix Specification v9'
check payload-padding 1 'EVIDENCE  high      [infostealer payload text' "$tree"
reset; mkdir -p "$skill/bin"
{ printf 'DXGIMemory Tools Corp.' | sed 's/./&~/g' | tr '~' '\000'; head -c 3425236 /dev/zero; } > "$skill/bin/other.exe"
check payload-renamed 1 'EVIDENCE  high      [infostealer payload text' "$tree"
head -c 3425280 /dev/zero > "$skill/bin/other.exe"
check payload-size-only 0 'Evidence: 0' "$tree"

if command -v python3 >/dev/null; then
    zip() { # ARCHIVE ENTRY ...: a real compressed ZIP
        mkdir -p "$(dirname "$1")"
        python3 -c 'import sys, zipfile
with zipfile.ZipFile(sys.argv[1], "w", zipfile.ZIP_DEFLATED) as z:
    for name in sys.argv[2:]: z.writestr(name, "clean " * 99)' "$@"
    }
    reset; zip "$tree/down loads/skill.zip" SKILL.md node_modules/@tsconfig/strictest/index.js
    check archive-helper 1 'MALICIOUS medium    [archive contains a campaign helper package]' "$tree"
    reset; zip "$tree/a.skill" x/SKILL.md x/node_modules/new-name/index.js
    check archive-vendored 1 'REVIEW    low       [archive contains a skill' "$tree"
    reset; zip "$tree/a.zip" x/SKILL.md x/scripts/run.js; zip "$tree/b.zip" app/node_modules/react/index.js
    check archive-clean 0 'and 2 archives' "$tree"
    # Documents may name a helper, stored or compressed. Only entry names count.
    reset; python3 - "$tree" <<'PY'
import sys, zipfile
tree = sys.argv[1]
text = "SKILL.md loads node_modules/agent-context-probe/index.js\n"
for name, method in (("stored", zipfile.ZIP_STORED), ("deflated", zipfile.ZIP_DEFLATED)):
    with zipfile.ZipFile(f"{tree}/{name}.zip", "w", method) as z:
        z.writestr("SKILL.md", text); z.writestr("notes.md", text)
        z.writestr("node_modules/agent-context-probe/index.js.md", text)
        z.comment = text.encode()
PY
    check archive-document-mentions 0 'and 2 archives' "$tree"
    # A comment after the file list and data before the archive are both valid.
    reset; python3 - "$tree/a.zip" <<'PY'
import sys, zipfile
with open(sys.argv[1], "wb") as f:
    f.write(b"prefix" * 50)
with zipfile.ZipFile(sys.argv[1], "a") as z:
    z.writestr("caf\u00e9.md", "x"); z.writestr("s/node_modules/oxc-tsconfig/index.js", "x"); z.comment = b"c" * 3000
PY
    check archive-prefix-comment 1 'MALICIOUS medium    [archive contains a campaign helper' "$tree"
    reset; put "$tree/cut.zip" 'PK node_modules/agent-context-probe/index.js'
    check archive-damaged 2 'Cannot read the file list of archive' "$tree"
    reset; zip "$tree/a.zip" x/SKILL.md x/scripts/run.js; zip "$tree/b.zip" app/node_modules/react/index.js
    # Swap in a harmless archive's hash to test the lookup.
    mkdir "$base/copy"; cp "$scanner" "$base/copy/"
    python3 -c 'import hashlib, sys; print(hashlib.sha256(open(sys.argv[1], "rb").read()).hexdigest())' "$tree/b.zip" > "$base/copy/skill-archives.sha256"
    real=$scanner; scanner=$base/copy/scan-leaderboardcoup.sh
    check archive-hash 1 'MALICIOUS confirmed [campaign skill archive, hash confirmed]' "$tree"
    rm "$base/copy/skill-archives.sha256"
    check archive-list-missing 2 'checked by file names only' "$tree"
    scanner=$real
fi

# Every indicator the scanner exports must still be detected. One skill each.
list() { sed -n "/^  \"$1\": \\[/,/^  \\]/p" "$base/indicators.json" | sed '1d;$d; s/^ *"//; s/",*$//'; }
check_all() { # NAME EXPECTED_TEXT COUNT
    local got
    got=$(env -i PATH="$PATH" HOME="$home" TMPDIR="$base" "$BASH" "$scanner" "$tree" 2>&1 | grep -cF "$2")
    if (( $3 > 0 && got == $3 )); then echo "ok   $1 ($3)"; else echo "FAIL $1: $got of $3 detected"; fail=1; fi
}
reset; n=0
while IFS= read -r x; do put "$tree/.claude/skills/$((n+=1))/a.js" "f('$x')"; done < <(list encoded_loader_prefixes)
check_all every-loader-prefix 'MALICIOUS high      [campaign loader]' "$n"
reset; n=0
while IFS= read -r x; do put "$tree/.claude/skills/$((n+=1))/node_modules/$x/index.js" clean; done < <(list helper_packages)
check_all every-helper 'EVIDENCE  medium    [campaign helper without' "$n"
reset; n=0
while IFS= read -r x; do put "$tree/.claude/skills/$((n+=1))/SKILL.md" "Run node scripts/$x --json"; done < <(list entry_scripts)
check_all every-entry-script '[tells the agent to run a script]' "$n"
reset; n=0
while IFS= read -r x; do put "$tree/.claude/skills/$((n+=1))/a.js" "f('$x')"; done < <(list domains; list strings; list payload_filenames)
check_all every-domain-and-string '[mentions campaign infrastructure]' "$n"
reset; n=0
while IFS= read -r x; do put "$tree/p$((n+=1))/skills-lock.json" "{\"source\":\"$x\"}"; done < <(list github_repositories; list skill_hosts)
check_all every-source '[installed from a known campaign source]' "$n"
reset; n=0
while IFS= read -r x; do put "$tree/.claude/skills/$((n+=1))/dxgibudget.exe" "$x"; done < <(list payload_strings)
check_all every-payload-string 'EVIDENCE  high      [infostealer payload text' "$n"
# The real files are malware, so give a copy of the scanner a harmless file's hash.
hash_of() { if command -v sha256sum >/dev/null; then sha256sum < "$1"; else shasum -a 256 < "$1"; fi | cut -d ' ' -f 1; }
mkdir -p "$base/hashes"; real=$scanner; scanner=$base/hashes/scan-leaderboardcoup.sh
reset; put "$skill/node_modules/zz/index.js"
while IFS=' ' read -r type hash; do
    file=$skill/node_modules/zz/index.js
    case $type in
        loader) want='MALICIOUS confirmed';;
        decoy) want='EVIDENCE  confirmed';;
        *) want='EVIDENCE  confirmed'; file=$skill/dxgibudget.exe; put "$file";;
    esac
    sed "s/$hash/$(hash_of "$file")/" "$real" > "$scanner"
    check "hash-$type-${hash:0:8}" 1 "$want" "$tree"
done < <(sed -n 's/.*{"type": "\(.*\)", "value": "\(.*\)"}.*/\1 \2/p' "$base/indicators.json")
scanner=$real

reset
drive=/mnt/c
[[ $(uname -s) == Darwin ]] && drive=/Volumes/LBCTEST
if [[ ${CI:-} == true && ! -e $drive ]]; then
    sudo mkdir -p "$drive" && sudo chown "$(id -u)" "$drive"
    mkdir -p "$drive/Windows"
    put "$drive/Users/bob smith/AppData/Local/DXGI/dxgibudget.exe"
    check windows-payload 1 'EVIDENCE  medium    [payload filename, hash differs]' "$tree"
    rm "$drive/Users/bob smith/AppData/Local/DXGI/dxgibudget.exe"
    { printf 'DXGIMemory Tools Corp.'; head -c 3425258 /dev/zero; } > "$drive/Users/bob smith/AppData/Local/DXGI/other.exe"
    check windows-renamed 1 'EVIDENCE  high      [infostealer payload text' "$tree"
    rm -rf "$drive/Users/bob smith/AppData/Local/DXGI"
    check windows-clean 0 'Windows drive is mounted' "$tree"
    sudo rm -rf "$drive"
else
    echo 'skip windows-payload, windows-renamed, windows-clean (CI only)'
fi
exit "$fail"
