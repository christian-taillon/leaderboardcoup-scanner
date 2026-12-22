#!/usr/bin/env bash
# Online check: does the scanner detect everything in JFrog's current lists?
# Needs curl. Downloads two CSV files; never contacts campaign infrastructure.
set -u
export LC_ALL=C
scanner=$(cd "$(dirname "$0")/.." && pwd)/scan-leaderboardcoup.sh
base=$(mktemp -d "${TMPDIR:-/tmp}/lbc-reconcile.XXXXXXXX") || exit 2
trap 'rm -rf "$base"' EXIT
url=https://research.jfrog.com/leaderboardcoup-skills-sh-campaign
curl -fsS --retry 3 "$url-github-kit-skills.csv" -o "$base/repos" || exit 2
curl -fsS --retry 3 "$url-windows-infostealer-campaign-skills.csv" -o "$base/hosts" || exit 2
[[ $(head -n 1 "$base/repos") == repo,skill,helper_sha256_prefix,* ]] || { echo 'Repository CSV format changed.' >&2; exit 2; }
[[ $(head -n 1 "$base/hosts") == host,skill,digest,* ]] || { echo 'Host CSV format changed.' >&2; exit 2; }

# Install commands go through the scanner, so this tests matching, not just the list.
mkdir -p "$base/home" "$base/empty"
for list in repos hosts; do
    tail -n +2 "$base/$list" | cut -d , -f 1 | sort -u > "$base/sources"
    sed 's/^/npx skills add /' "$base/sources" > "$base/home/.bash_history"
    env -i PATH="$PATH" HOME="$base/home" TMPDIR="$base" "$BASH" "$scanner" "$base/empty" 2>&1 |
        sed -n 's/.*install command for a known campaign source, line \([0-9]*\).*/\1/p' > "$base/lines"
    awk 'FNR == NR { hit[$1] = 1; next } !(FNR in hit)' "$base/lines" "$base/sources" > "$base/missing-$list"
    # An empty "lines" file makes awk treat the sources as the first file.
    [[ -s $base/lines ]] || cp "$base/sources" "$base/missing-$list"
    printf '%s: %d published, %d not detected\n' "$list" "$(wc -l < "$base/sources")" "$(wc -l < "$base/missing-$list")"
done
tail -n +2 "$base/repos" | cut -d , -f 3 | sort -u | while read -r prefix; do
    [[ -z $prefix ]] || grep -q "$prefix" "$scanner" || echo "loader hash $prefix"
done > "$base/missing-hashes"
tail -n +2 "$base/hosts" | grep -oE 'sha256:[0-9a-f]{64}' | cut -d : -f 2 | sort -u |
    comm -23 - "$(dirname "$scanner")/skill-archives.sha256" > "$base/missing-archives"
printf 'archive hashes: %d not in the list\n' "$(wc -l < "$base/missing-archives")"
printf 'loader hashes: %d not detected\n' "$(wc -l < "$base/missing-hashes")"
cat "$base"/missing-*
[[ -z $(cat "$base"/missing-*) ]]
