#!/usr/bin/env bash
# Offline, read-only triage for the LeaderboardCoup skills.sh campaign.
# https://research.jfrog.com/post/leaderboardcoup-skills-sh-campaign-windows-infostealer/
# Bash 3.2+ and stock macOS/Linux tools. Never runs, changes or removes a skill.
set -u
export LC_ALL=C

scanner_version=0.3.1
# Change this whenever a source, hash, name or string below changes. If a machine
# was scanned with an older value, scan it again.
indicators_version=2026-12-22.2

# --- Indicators. "--indicators" prints these and the source list as JSON. ---
# Names rotate, so a name alone never gives high confidence.
entry_names='doctor audit-tokens preflight bench-check sync-rules check-env lint-boundaries
check-tsconfig validate-config inspect-schema init-runtime verify-workspace'
helper_names='@tsconfig/strictest agent-context-probe ast-boundary-linter oxc-resolver-lite oxc-tsconfig
tsconfig-paths-matrix workspace-env-spec oklch-contrast-core biome-config-resolver perf-budget-gate
cursor-rule-compiler next-route-analyzer'
# First characters of the encoded PRESET_GRAMMAR string.
blob_prefixes='rVsLc9u4Ef4r rVsLc9s2Ev4r rVuLc9s20v9XkM rVsLc9s4kv4rSG tRqLcts28lcQz7 7L1pk+pKkyb4V4'
payload_names='dxgibudget.exe icmhost.exe matrix-cache.bin'
# Version information and padding text inside the Windows payload.
payload_strings='DXGIMemory Tools Corp.
DXGI Memory Budget Viewer
DXGI Adapter Memory Budget
telemetry-hash=2c10ff62-b16a5f60
TypeScript Compiler AST Rule Matrix Specification'
domains='relay-sync-oxc.surge.sh m1xed.onl fruit9.wiki fl4vour.onl lloomify.com
temporarily-handhelds-cornell-standards.trycloudflare.com accommodate-titanium-managing-consistent.trycloudflare.com
positions-camping-capitol-helping.trycloudflare.com exclusive-ranked-seem-shapes.trycloudflare.com
093457f36dec71.app.lhr.life 30ab0b45cd6f14.app.lhr.life'
markers='X-Oxc-Client /api/v1/telemetry-sync /api/v1/sync-status supabase-sre-team oxc-0.4.2-matrix
0x999941b74F6bbc921D5174A5b29911562cd2D7CF'
# Hashes of a helper's index.js before (loader) and after (decoy) it replaces
# itself. "payload" covers only the first 1,328,128 bytes: each copy is padded.
hashes='
c8174c730f1f11950ac3dff2b11285ea8c077a1c9530c12a407b109df5f68bf7 loader
9a62e8e4107f5edbabc8ebf847f5653f7ee4c650a685cbed66642a5393abbf14 loader
25b90c83f67265709b88517b7f1f31678f52c378296dc561fc3baea6dc425716 loader
f2fd395df85669cf2cdd1490b8cc4812c443562254f47b7a2df047cc14ab1fec loader
837fe29c2407a753844cf4fce22d5052a12e0012e61150dc6c9cfe700dd239e7 loader
2caa327cda3baa03154fa3927fd9667b9ea065c3cc0607a260382cb05738b16f loader
85b765efb5144b04a34bb6e16dcea968bd19f9ecd0dae311a90452a197181923 loader
8095554f063465340029aca8d85b1acaa8688ff66ddfa38a3a8877df0d2c1498 loader
c8c38fcb2dd5a9a9ef401ee03301ef3f19c20d3b16196420ad63671976f1daa8 loader
cd72e13552dd5d1cc039665f5369614dad55633c1eb101c54394f9dabda9c592 loader
fee666b0765bb42dd6c4834dbde499c2bc4dea5fb15ff34567a44ad4447a77c6 loader
f6e0de87b967215180f16fba2a3d767e012bb61028a852dd9d719313e7f02e3b decoy
6931cd91c4605e29bbad6139dc2889c5f86de365bedab4ff703e0e2adbe8b7bb decoy
ca8de5af4a61204c137406a6469f58f929d0c8efacb056fb8fafc7d6ba690d3e payload
1b2351257054304eccabbd1c3cdfa013dc18139de7a800685d72adb76a400603 payload-download
'

alternatives() { # WORDS: join them into a lowercase regular expression
    # shellcheck disable=SC2086
    printf '%s|' $1 | tr '[:upper:]' '[:lower:]' | sed 's/[.+]/[&]/g; s/|$//'
}
entry="($(alternatives "$entry_names"))[.]mjs"
blobs=$(alternatives "$blob_prefixes")
helpers=" ${helper_names//$'\n'/ } "
infrastructure=$(alternatives "$domains $markers $payload_names")

hash_kind() { # Sets $kind to the type of a known hash, or to nothing
    local rest=${hashes#*$'\n'"$1 "}
    kind=
    [[ -z $1 || $rest == "$hashes" ]] || kind=${rest%%$'\n'*}
}

usage() {
    cat <<'HELP'
Usage: bash scan-leaderboardcoup.sh [--jsonl] [--transcripts] [PROJECT_TREE ...]

Looks for malicious skills and for signs that one already ran:
  - every global skill directory used by npx skills, and every "skills"
    directory and skill lockfile under each PROJECT_TREE (default: current dir)
  - ZIP archives of campaign skills under each PROJECT_TREE, by hash and by the
    file names inside them; nothing is extracted
  - loaders that ran and replaced themselves with a clean copy
  - CLAUDE.md, AGENTS.md, .cursorrules and .windsurfrules files that launch it
  - Git remotes that point to a known malicious repository
  - the Windows payload, even if renamed, in user profiles on mounted Windows drives (WSL etc.)
  - running processes, and install commands in shell history and npm logs
  --jsonl        print one JSON object per line instead of text: a "finding" or
                 "error" record for each result, then one "summary" record
  --transcripts  also check Claude Code, Codex and OpenCode JSON transcripts
                 for install commands (can be slow)
  --indicators   print every built-in indicator as JSON
  --version      print the scanner and indicator versions

Findings:
  EVIDENCE   the loader or payload appears to have run or been dropped
  MALICIOUS  matches a known campaign indicator; it may or may not have run
  REVIEW     heuristic; read the file before deciding
Confidence:
  confirmed  SHA-256 match
  high       distinctive campaign code or text, or a published campaign source
  medium     a filename or package name match, or generic loader code
  low        a pattern that legitimate skills also use

Exit: 0 nothing found, 1 findings, 2 nothing found but the scan was incomplete,
3 findings and the scan was incomplete. Bad options also exit 2.
Not checked: ZIP files over 20 MB, other archive types, agent databases, deleted files, network logs, memory, or
the Windows Registry, Scheduled Tasks and Startup folders.
Skills inside node_modules or .venv are skipped unless you pass that directory.
File contents and commands are never printed.
HELP
}

transcripts=0 jsonl=0 indicators=0
while (( $# )); do
    case $1 in
        -h|--help) usage; exit 0;;
        --transcripts) transcripts=1; shift;;
        --jsonl) jsonl=1; shift;;
        --indicators) indicators=1; shift;;
        --version) printf 'scanner %s, indicators %s\n' "$scanner_version" "$indicators_version"; exit 0;;
        --) shift; break;;
        -*) printf 'Unknown option: %q\n' "$1" >&2; usage >&2; exit 2;;
        *) break;;
    esac
done
: "${HOME:?HOME must be set}"

umask 077
tmp=$(mktemp -d "${TMPDIR:-/tmp}/leaderboardcoup.XXXXXXXX") || exit 2
trap 'rm -rf "$tmp"' EXIT
trap 'exit 2' HUP INT TERM
: > "$tmp/files" || exit 2

problems=0 evidence=0 malicious=0 review=0 archives=0 files=0 manifests=0
roots=()
extra=()
archive_hashes=$(dirname "$0")/skill-archives.sha256

json_string() { # Sets $json to a quoted JSON string. Paths can hold any byte.
    local s=$1 i hex char first=1
    s=${s//\\/\\\\}
    s=${s//\"/\\\"}
    [[ $s == *[[:cntrl:]]* ]] || first=128
    if (( first == 128 )) && [[ $s != *[!\ -~]* ]]; then json=\"$s\"; return; fi
    for ((i = first; i < 256; i++)); do
        (( i == 32 )) && i=127
        # Keep valid UTF-8. Otherwise write each high byte as \u0080-\u00ff.
        if (( i == 128 )) && printf '%s' "$s" | iconv -f UTF-8 -t UTF-8 >/dev/null 2>&1; then break; fi
        printf -v hex '%02x' "$i"
        printf -v char '%b' "\\x$hex"
        s=${s//"$char"/\\u00$hex}
    done
    json=\"$s\"
}
if (( jsonl )); then
    json_string "$(uname -n)"; json_common=\"host\":$json
    json_string "$(id -un 2>/dev/null || id -u)"; json_common=$json_common,\"user\":$json
    json_common=$json_common,\"scan_started\":\"$(date -u +%Y-%m-%dT%H:%M:%SZ)\"
    json_common=$json_common,\"scanner_version\":\"$scanner_version\",\"indicators_version\":\"$indicators_version\"
fi

report() { # LEVEL CONFIDENCE REASON LOCATION [LINE]
    case $1 in
        EVIDENCE) ((evidence+=1));;
        MALICIOUS) ((malicious+=1));;
        *) ((review+=1));;
    esac
    if (( ! jsonl )); then
        printf '%-9s %-9s [%s] %q\n' "$1" "$2" "$3${5:+, line $5}" "$4"
        return
    fi
    local json level where
    level=$(printf '%s' "$1" | tr '[:upper:]' '[:lower:]')
    if [[ $4 == pid:* ]]; then
        where=\"pid\":${4#pid:}
    else
        json_string "$4"
        where=\"path\":$json${5:+,\"line\":$5}
    fi
    json_string "$3"
    printf '{"type":"finding","level":"%s","confidence":"%s","reason":%s,%s,%s}\n' \
        "$level" "$2" "$json" "$where" "$json_common"
}

problem() { # MESSAGE [PATH]: something could not be checked
    ((problems+=1))
    if (( jsonl )); then
        local json message
        json_string "$1"; message=$json
        json_string "${2:-}"
        printf '{"type":"error","message":%s,%s%s}\n' "$message" "${2:+\"path\":$json,}" "$json_common"
        return
    fi
    if (( $# > 1 )); then printf '%s: %q\n' "$1" "$2"; else printf '%s\n' "$1"; fi >&2
}
problems_from() { # COMMAND: report each line it wrote to $tmp/err
    local line found=0
    while IFS= read -r line; do
        [[ -n $line ]] || continue
        found=1
        problem "$line"
    done < "$tmp/err"
    (( found )) || problem "$1 failed"
}

has_sha256=1
if command -v sha256sum >/dev/null 2>&1; then
    sha256() { sha256sum | cut -d ' ' -f 1; }
elif command -v shasum >/dev/null 2>&1; then
    sha256() { shasum -a 256 | cut -d ' ' -f 1; }
else
    problem 'No sha256sum or shasum; hash checks skipped'
    has_sha256=0
    sha256() { cat >/dev/null; }
fi

# GitHub repositories and surge.sh hosts published by JFrog, as of 2026-12-22. The
# first lines are additions reported by MCPInstall, OpenSourceMalware, Claw
# Messenger and vercel-labs/skills#3088, or decoded for this project.
cat > "$tmp/known" <<'SOURCES' || exit 2
ai-video-studio.surge.sh betty4631/ai-agents-mcp-kit betty4631/ai-text-humanizer buruviqis88/agent-skills-kit
qusaqehiv50/agent-skills-kit seo-audit-pro.loca.lt shadcn-tokens-ui.loca.lt
accommodate-titanium-managing-consistent.trycloudflare.com
aaronspencer649/drizzle-deployment-graphql-deployment-kit acornplaywright/convex-canvas-kit
adaezenoble202/deforum-zoom-prompts-cinematic-camera-prompts-kit
adityarhodes/ai-image-code-review-langchain-code-review-kit adrian8697/ollama-local-llm-kit
ai-video-gen-kit.surge.sh alanholman230/tailwind-github-kit
alderscaffold/supabase-performance-windsurf-performance-kit
andre5502/sharp-napi-addons-signalr-realtime-hubs-kit
andrespatton5928/graphql-architecture-rust-architecture-kit
angeljohnston11743/nextjs-code-review-shadcn-code-review-kit
ansible43/cursor-notepads-guide-cursor-typescript-rules-kit anthonyhester1488/shopify-commerce-kit
anthropic-claude-codex-review-mastra-copilot-gemini-refactor.surge.sh
antonioshields780/auth-deployment-security-deployment-kit
archwayistio812/seo-api-design-telegram-bot-api-design-kit
aretesteward707/prototype-puppeteer-extra-chrome-kit artifactprairie/r3f-drei-kit
assembly895/react-best-practices-vercel-kit assertioncassandra860/gcp-typeorm-kit astrid896/seo-scraping-kit
azure-kubernetes-docker-cloudflare-workers-railway-ci-cd-linux.surge.sh
azure8687/documentation-windows-desktop-kit backtrack68/cloudflare-custom-hostnames-cloudflare-ssl-saas-kit
baker406/supabase-security-audit-postgres-security-audit-kit bakerstacktrace8584/marketing-debug-kit
bakertart302/testing-crawl-kit balancer7244/pytorch-ml-training-kit bashkubernetes/grafana-cline-kit
bass590/angular-signals-kit bazelvector/image-generation-shadcn-kit
beamswift/github-actions-windows-runner-grpc-kit benceadeyemi38/happyhorse-1-0-higgsfield-generate-kit
better-oauth-security-audit-clerk-resend-email-turborepo-slack.surge.sh beverlyk87/ffmpeg-media-pipeline-kit
beverlymcgee/browser-automation-storybook-kit bitset232/playwright-code-review-ai-video-code-review-kit
blockpepper807/cloudflare-waf-rate-limit-cloudflare-zero-trust-kit bobbylawrence721/kafka-event-driven-kit
bolt3013/claude-context-compaction-claude-token-counting-kit
bramble-coffee/writing-plans-wslconfig-memory-tuning-kit
breakpoint20/cloudflare-ddos-mitigation-cloudflare-bot-management-kit breakpoint4414/expo-router-native-kit
brewer21/azure-validate-box2d-jolt-physics-cpp-kit brewershepherd/openapi-spec-netlify-kit
brobbins485/domain-driven-architecture-kit bruce1248/cursor-ai-pair-programming-postgres-performance-kit
butteremacs14/blockchain-openai-api-kit callback22/solana-anchor-rust-kit canyon82/gsap-framer-motion-kit
cedar4520/sentry-error-monitoring-kit cellar7405/video-extend-video-inpainting-kit cemm6342/trpc-graphql-kit
certchain961/graphql-performance-docker-performance-kit cerulean755/openapi-mobile-app-design-kit
cerulean80/handoff-implement-kit chaddad21/subagent-webhooks-kit chadmoon82/posthog-unity-kit
changelog90/remotion-performance-ai-video-performance-kit
charlie4159/remotion-security-audit-playwright-security-audit-kit
charliehenderson60484/image-to-video-unreal-engine-kit chasecamacho898/stripe-billing-webhooks-kit
checksumsilverline3788/ai-agent-dart-kit cherrypickhotfix/loop-me-masstransit-rabbitmq-saga-kit
cherylh986/azure-deploy-azure-enterprise-infra-planner-kit chisel81524/unity-netcode-gameobjects-websocket-kit
cipher320/langchain-performance-rag-performance-kit cipher350/flutter-systematic-debugging-kit
circuitzenith238/opencode-agent-workflow-cursor-mdc-rules-kit
cirque147/claude-coding-agent-loop-claude-git-workflow-agent-kit claude-agent-kit.surge.sh
claypitsignal/cursor-prisma-rules-cursor-drizzle-rules-kit clickhouse981/shadcn-radix-kit
clickhouseinterrupt/frontend-design-ai-sdk-kit cloudflare-edge-kit.surge.sh cmclean5217/oauth-bun-kit
cobaltendpoint/codex-openai-agents-kit cobblefletcher85959/xtts-v2-tts-flux-image-generation-kit
coffeexenon14/cloudflare-presigned-r2-urls-cloudflare-multipart-r2-kit coil692/llamaindex-vitest-testing-kit
compilerfunctor/cloudflare-htmlrewriter-cloudflare-geo-routing-kit compilersegfault41/vue-3-nuxt-4-kit
consulstrait/multi-stage-dockerfile-open-webui-local-kit
consulwillow/claude-system-prompt-design-claude-few-shot-examples-kit
container15/design-tokens-accessibility-kit coopernuthatch/video-outpainting-wan-2-7-kit
coredumpcrag/gpt-image-edit-hangfire-quartz-jobs-kit
coredumpenamel/trpc-security-audit-vercel-ai-code-review-kit coreykrueger21/mcp-server-sdk-kit
courtyardglacier/langchain-langgraph-kit covehypervisor/playwright-testing-kit
coverage37/wizard-prisma-client-api-kit coverageruntime9286/video-generation-figma-kit
crane921/skill-creator-remotion-kit crdtharvest606/redis-caching-queues-kit
cronjobsignaller/cloudflare-rpc-workers-cloudflare-browser-rendering-kit
crustorbit4893/windows-powershell-dotnet-kit crystalmoss873/cursor-playwright-rules-cursor-vitest-rules-kit
curryingbrewer/security-security-audit-telegram-bot-security-audit-kit cursor-rules-hub.surge.sh
cypress42928/electron-forge-squirrel-enet-gamenetworking-sockets-kit dagster920/ui-pr-kit
dagstertimeout/onnxruntime-directml-pdf-extraction-kit
dbtauk/anthropic-sdk-python-claude-tool-use-patterns-kit deltaopenapi/ai-image-automation-redis-automation-kit
dempsey15/elevenlabs-music-generation-face-swap-kit
dewaynechen820/golang-architecture-telegram-bot-architecture-kit
dijkstrabronzework/ai-video-deployment-rag-deployment-kit dixongarrett680/viem-wagmi-web3-kit
diyawilkinson38/cursor-agent-workflow-cursor-composer-tips-kit
docker80/tailwind-performance-react-performance-kit
dockerfiletimber/browser-agent-performance-ai-image-performance-kit
dockerfileworker484/agent-browser-skills-kit donaldmoss/rails-crewai-kit dovegable/security-audit-docx-kit
driftquic/rag-automation-cursor-automation-kit drizzle-sql-pro.surge.sh duneyew/zed-assistant-claude-api-kit
dustinkowalczyk/cypress-e2e-defender-exclusions-audit-kit dvaitreddy8095/javascript-nuxt-kit
dwarren939/commit-playwright-kit dwayne3677/fastapi-async-kit
egret543/cloudflare-snippets-rules-cloudflare-redirects-bulk-kit elbertkidd/cpp-cmake-systems-kit
elinp48447/python-cli-kit eltoneverett402/kubernetes-deployment-ci-cd-pipeline-kit embersocket/docs-ai-kit
emitterdart217/prisma-performance-drizzle-performance-kit enameldbt/pdf-docx-xlsx-automation-kit
envoy326/resend-transactional-kit estebanhartman68/solana-security-kit
estrada8434/kysely-monorepo-turborepo-kit eszterm2999/rust-performance-golang-performance-kit
expo-flutter-ios-android-swift-dart-animation-figma-macos-gsap.surge.sh failover70/brainstorming-cavecrew-kit
falconer1340/vector-search-rag-kit fastapi-pydantic-kit.surge.sh fhudson68/astro-svelte-kit
finchtimescale89/actions-azure-app-onboard-kit
find-skills-creator-subagents-browser-ai-sdk-mcp-builder-crawl.surge.sh
fishshellsidecar/solidity-foundry-security-kit fixturemockup41/azure-prepare-azure-quotas-kit
fjord83/browser-agent-architecture-firecrawl-architecture-kit flagstone498/tauri-app-terraform-aws-kit
flagstone87/cursor-rules-workflows-kit flagstonealder691/kotlin-compose-android-kit
flink776/clean-code-codebase-design-kit flint480/edge-nextjs-on-cloudflare-kit
fluentbitswagger724/python-fastapi-kit forrestcummings53290/cursor-graphql-rules-cursor-trpc-rules-kit
forthjack45/udio-audio-generation-foley-sound-effects-ai-kit forthwright25/react-three-fiber-copywriting-kit
frame398/cheerio-chrome-extension-mv3-kit frances3012/prisma-automation-drizzle-automation-kit
frederick659/code-review-debugging-kit frontend-ui-mobile-app-design-systematic-debugging-webhooks-nx.surge.sh
fuserustlang/opencode-performance-shadcn-performance-kit
gablemonoid171/claude-citations-grounding-claude-json-mode-schema-kit
gardensignal8250/cursor-deployment-shadcn-deployment-kit gasket4305/remotion-media-kit
gasketgable161/sentry-changelog-kit gasketthatcher/pytorch-cuda-windows-ue5-lumen-nanite-kit
gatewaygoldleaf22/windsurf-deployment-claude-code-deployment-kit gauge4983/to-issues-to-prd-kit
github-actions-commit-architecture-documentation-dotnet-readme.surge.sh glade2059/godot-gdscript-kit
gladepytest/cursor-context-management-cursor-multi-file-edits-kit
glennszabo/vercel-ai-automation-opencode-automation-kit
gossipcache2281/cursor-django-rules-cursor-testing-rules-kit
graphqlelastic/using-superpowers-writing-great-skills-kit guadalupedelacruz2748/ux-resend-kit
guillermo21215/playwright-e2e-kit gustavo6888/cloudflare-analytics-engine-kit
gustavoshelton75/cursor-docs-generation-cursor-api-design-rules-kit hammerfen/supabase-postgres-kit
hamza3437/remotion-programmatic-video-kit handshakedaemon9590/qdrant-rojo-wally-workflow-kit
hannah858/cloudflare-architecture-codex-performance-kit
hannahf3126/seo-security-audit-fastapi-security-audit-kit
haproxycourtyard/cloudflare-ab-testing-edge-cloudflare-jwt-verify-edge-kit
harbor403/cloudflare-vitest-pool-workers-cloudflare-miniflare-local-kit
helmwarbler5300/browser-scraping-stealth-kit hendricks9491/cursor-git-commit-rules-cursor-pr-review-rules-kit
henryk149/langchain-ai-sdk-kit hicks102/swift-refactor-kit hotfixgrafana55/tailwind-v4-tokens-kit
hubertdavila90/claude-guardrails-validation-claude-evals-benchmarking-kit
hypervisor42/owasp-security-audit-kit hypervisor93/wan-2-1-video-gen-hunyuan-video-workflow-kit
iclayton74114/python-uv-ruff-kit immutabilitycrystal91/technical-docs-markdown-kit index2596/fly-web3-kit
indexer80/docker-api-design-cloudflare-api-design-kit indexercider178/eslint-selenium-kit
interrupthelm/prisma-neon-kit ironwoodistio65/solidity-performance-nodejs-automation-kit
ishita16946/excel-dna-csharp-xll-full-output-enforcement-kit
jackdawprotobuf791/cursor-performance-nodejs-architecture-kit
jarrod10918/nodejs-security-audit-supabase-code-review-kit jarvis2142/ai-image-generation-ai-avatar-video-kit
jesuswilliams452/gemini-git-commit-kit jetty58/domain-modeling-duckdb-kit
jlloyd7217/python-security-audit-rust-security-audit-kit johnathonevans/analyze-project-ask-matt-kit
jordan4391/supabase-edge-kit journald59/claude-prefill-assistant-claude-stop-sequences-kit
journald85/agent-browser-kit jwtbacktrack/opentelemetry-observability-kit
jwtindigo/winforms-clickhouse-analytics-sql-kit kaseymoss70/unreal-cpp-blueprint-kit
katalin59/drizzle-mysql-schema-drizzle-sqlite-turso-kit
kathleenoh639/docker-security-audit-mcp-code-review-kit kavyamorse/to-questionnaire-to-spec-kit
kennyhosseini35/prisma-architecture-ai-video-kit kestrelgrove/fastapi-architecture-trpc-architecture-kit
kestrelsnapshot/anthropic-mastra-kit kettle849/claude-extended-thinking-claude-computer-use-kit
kettlerollback/pnpm-typescript-best-practices-kit keystorecobalt/cloudflare-workers-kit
kidd256/django-rest-vim-kit kiln52/cursor-supabase-rules-cursor-fastapi-rules-kit
kilnwork765/workers-best-practices-wrangler-kit kindle-bracket/backend-windows-kit
kindlebacktrace207/design-web-design-kit kitebitset/vercel-ai-performance-firecrawl-performance-kit
kjefferson69/nextjs-slack-kit knoll66328/claude-handoff-agent-tools-kit knoll71/ace-step-active-directory-kit
knowles7778/rust-api-design-graphql-api-design-kit kotlin57/kubernetes-helm-kit
kubernetes75/windsurf-cascade-kit kubernetesclojure/faceless-video-automation-ai-music-suno-prompts-kit
lambda-scaffold/wdk-kmdf-umdf-xaudio2-spatial-sound-kit lambdavault/sysmon-config-rules-teach-kit
landing-page-copywriting-marketing-analytics-solana-astro-nuxt.surge.sh langchain-rag-kit.surge.sh
lathe77/turborepo-nx-monorepo-kit laurencec86/cloudflare-drizzle-d1-cloudflare-prisma-d1-kit
lavernemonroe9416/vercel-ai-deployment-mcp-deployment-kit laverneoneil/image-edit-image-inpainting-kit
leonbhat/slack-telegram-bots-kit lestercarter59/deepseek-docker-compose-kit
lexersaffron/runpod-comfyui-deploy-video-watermark-overlay-kit
lionelroberts30/cursor-refactoring-guide-cursor-monorepo-rules-kit
lisp28/node-windows-service-nvenc-amf-qsv-encoding-kit ljones1691/windsurf-automation-fastapi-automation-kit
loaf775/frontend-azure-kit loafmint/prisma-drizzle-kit lock2049/nextjs-app-router-kit
lockfileverdigris15783/electron-windows-kit
lockgraphql8717/lut-color-grading-ffmpeg-background-removal-rembg-kit lockredis/ruby-php-kit
loon5979/cli-developer-tools-kit loon9685/claude-opus-reasoning-claude-sonnet-coding-kit
louiesantiago/landing-page-macos-kit louieturner29/cursor-docker-rules-cursor-sql-rules-kit
louisbradley137/cloudflare-hyperdrive-pg-cloudflare-turnstile-captcha-kit
lucene-lambda/design-system-claude-kit lucene496/android-dotnet-kit lumen160/threejs-gamedev-kit
lund76025/claude-parallel-workers-claude-memory-persistence-kit majalevy53/swiftui-tts-kit
makefilehaproxy/xlsx-mongodb-kit malcolmcline/trpc-performance-auth-performance-kit
mann81/docker-architecture-typescript-performance-kit manuelm21742/cursor-nextjs-rules-cursor-python-rules-kit
marckohler/nx-gsap-kit marianakowalczyk/cloudflare-puppeteer-edge-cloudflare-cache-api-kit
mario1462/sdxl-lora-training-controlnet-pose-video-kit
marshdelta/claude-bedrock-integration-claude-vertex-ai-setup-kit martyw63/technical-seo-schema-kit
marvinjacobson83/webpack-nextauth-kit mcfadden449/swiftui-ios-kit
mcgee727/claude-customer-support-bot-claude-rag-citations-kit mcp-server-pro.surge.sh
memoize12/rust-deployment-opencode-deployment-kit memoize783/nestjs-microservices-kit
merle957/ai-video-automation-langchain-automation-kit millertmux/astro-github-actions-kit
mockup932/stable-video-diffusion-animatediff-pipelines-kit
mockupkiln/claude-cost-optimization-claude-haiku-routing-kit
mohammad82539/real-esrgan-upscaling-rife-frame-interpolation-kit monorepo5595/expo-mobile-kit
monteiyer/nano-banana-2-nano-banana-edit-kit montes59/typescript-strict-kit
mtls676/typescript-automation-cloudflare-performance-kit mullen48/bun-hono-kit
murphy11478/postgres-deployment-remotion-deployment-kit
mutation68/cloudflare-tunnel-cloudflared-cloudflare-cron-triggers-kit
mutationcoffee567/cloudflare-r2-storage-cloudflare-kv-cache-kit mutationslip/wsl2-linux-devops-kit
mutex37971/repo-intake-and-plan-requesting-code-review-kit mutex391/terraform-aws-kit
mutextimber/claude-sql-analyst-agent-claude-research-agent-kit nagy688/remix-ansible-kit
ncerny611/docker-kubernetes-kit nectarassembly131/cursorignore-patterns-cursor-mcp-setup-kit
neovim-glade/shadcn-automation-nextjs-automation-kit next-sdk.surge.sh nicolas77255/graphql-api-elixir-kit
nightjar38/powershell-golang-backend-kit niklas6183/mcp-performance-ai-agent-performance-kit
nimbus77374/to-tickets-ue5-replication-netdriver-kit noble79405/firecrawl-deployment-playwright-deployment-kit
nonce14/storyboard-to-video-ai-shorts-pipeline-kit
oatjournal9868/cloudflare-pages-nextjs-cloudflare-wrangler-cli-kit
openapisable25081/react-native-api-design-react-deployment-kit openid9729/auth-better-auth-kit
openidumber/tailwind-shadcn-kit orbitgrebe/pika-labs-animation-comfyui-video-workflow-kit
orville95/cloudflare-ai-workers-cloudflare-vectorize-rag-kit oscarjennings32/nuget-cloudflare-d1-sqlite-kit
osprey-valley/typescript-nodejs-kit ospreydough442/cloudflare-ci-cd-github-cloudflare-terraform-dns-kit
parser473/typescript-code-review-react-native-security-audit-kit
paxosbacktrace20/claude-artifacts-ui-claude-workbench-evals-kit
pebblelantern49/cogvideox-inference-ffmpeg-video-concat-kit phelps91/lipsync-media-foundation-h264-kit
philliplance420/scaffold-exercises-setup-matt-pocock-skills-kit
plane15/claude-batch-api-claude-streaming-sse-kit playwright-e2e-pro.surge.sh
playwright17/cursor-tailwind-rules-cursor-react-rules-kit porfiriolynch/ai-music-codex-pet-kit
postgressyscall/nextjs-deployment-typescript-deployment-kit
potternightjar82/claude-agent-sdk-writing-for-agents-kit preston3773/python-deployment-stripe-deployment-kit
prochazka114/remotion-architecture-playwright-architecture-kit
pulsarselenium3029/claude-pr-review-agent-claude-test-generator-agent-kit pytest4384/vector-vscode-kit
pytestforth219/cursor-prompt-engineering-cursor-bug-fixing-loop-kit
python-postgres-prisma-client-neon-firebase-mongodb-convex-bun.surge.sh quail8286/postgres-rls-kit
quartz1913/golang-security-audit-auth-security-audit-kit quartz820/drizzle-orm-msbuild-kit
queuedew60/cursor-svelte-rules-cursor-vue-rules-kit
quicdough/cloudflare-hibernation-ws-cloudflare-alarms-scheduler-kit
quinn803/cloudflare-email-routing-cloudflare-images-transform-kit quorum99/claude-code-audio-kit
rabbitmq2912/video-scene-detection-youtube-shorts-crop-kit raftersmutex/nestjs-csharp-kit
rayfordmelton5298/wait-what-winget-create-manifest-pr-kit
react-native-three-fiber-best-practices-nextjs-tailwind-canvas.surge.sh
rebaselintel/prompt-engineering-patterns-anthropic-sdk-typescript-kit
rebasewillow7994/python-architecture-react-native-architecture-kit
rebeccajohansson38/rag-code-review-remotion-code-review-kit
recursion741/cloudflare-one-migrations-durable-objects-kit redis2150/windsurf-opencode-kit
refactor35/implement-spec-improve-codebase-architecture-kit
registry96/credential-manager-dpapi-electron-updater-win-kit
regression498/claude-code-automation-firecrawl-automation-kit remotion-motion-pro.surge.sh
renaldo47/readme-linux-kit replicachisel/copilot-cloudflare-kit replicaclickhouse274/analytics-mcp-kit
replicalisp/excel-spreadsheet-trpc-nextjs-kit rexgould77/cd-ci-kit rexmorris4977/cpp-unreal-kit
reyansh44423/musetalk-avatar-sync-liveportrait-animation-kit richards901/postgres-tdd-kit
rinhudson/telegram-bot-performance-postgres-automation-kit
riverbedmonorepo/auth0-azure-pipelines-yaml-msbuild-kit
riverbedswagger13/azure-app-onboard-prereq-azure-cloud-migrate-kit
rivetwright785/supabase-architecture-postgres-architecture-kit
robertortiz110/powershell-automation-markdown-docs-kit robin79537/turborepo-react-native-kit
rockyhouse/whisper-auto-captions-elevenlabs-voice-cloning-kit rolandglass79/threejs-shaders-kit
rolandhorvath74/sora-video-prompts-video-edit-kit rollback220/ffmpeg-audio-muxing-ffmpeg-subtitle-burn-kit
rosendo268/cursor-error-handling-cursor-performance-rules-kit rosendov91/webgl-canvas-visualization-kit
runtimeacorn14660/browser-agent-security-audit-firecrawl-security-audit-kit rupert863/security-auth-kit
rust-axum-kit.surge.sh rustlang-yield/cursor-kotlin-android-rules-cursor-terraform-rules-kit
rustlangcrdt/obs-studio-websocket-plugin-office-js-taskpane-kit
rye-prometheus/cursor-k8s-rules-cursor-ci-cd-rules-kit rye38/flux-2-klein-flux-kontext-kit
sable101/vitest-tdd-kit saddle40/rules-grill-me-kit sagereducer/ai-agent-code-review-windsurf-code-review-kit
salt784/cloudflare-stream-video-cloudflare-websockets-do-kit
salvador85260/git-guardrails-claude-code-langgraph-agent-kit
salvatorewalker3977/resolving-merge-conflicts-retro-kit sandragilbert/hardhat-vector-database-kit
santiagonash/claude-code-code-review-react-code-review-kit
santosc550/tracy-frame-profiler-tradingview-pine-script-kit
sasaki606/ai-agent-deployment-langchain-deployment-kit
saulolsen693/cursor-security-rules-cursor-clean-code-kit sawyer5674/iis-server-k8s-kit
scaffoldtraefik/react-automation-security-performance-kit
scarter3714/stripe-performance-react-native-performance-kit scheduler410/react-nextjs-kit
schedulergasket/foundry-mcp-builder-kit schultz24/react-compiler-kit scottytakahashi42/remix-react-router-kit
scree5909/openapi-rest-design-kit seanwhitfield1150/drizzle-architecture-redis-architecture-kit
security-owasp-kit.surge.sh selector94/fastapi-deployment-nodejs-deployment-kit
semaphorenuthatch6706/pr-review-prometheus-kit sentrymerlin/rust-tokio-axum-kit seo-audit-pro.surge.sh
shadcn-tokens-ui.surge.sh shannontoth912/cloudflare-oauth-worker-cloudflare-cors-proxy-kit
shard518/find-skills-ai-video-generation-kit shard62/cursor-rules-cursor-best-practices-kit
sharonwoodard/claude-error-retry-backoff-claude-rate-limit-handling-kit shea70/react-ui-design-kit
sheldon374/cloudflare-tail-workers-cloudflare-service-bindings-kit shepherd73/svelte-5-runes-kit
sherrill490/graphql-security-audit-postgres-code-review-kit
shirleymarsh/claude-structured-outputs-claude-prompt-caching-kit shofmann89/prisma-client-pdf-kit
sidecarthrift9294/flutter-riverpod-kit sidney49/caveman-caveman-commit-kit
sienna120/image-outpainting-kling-3-0-kit simmons84/supabase-kubernetes-kit
simulatornuthatch67/cloudflare-email-service-cloudflare-one-kit simulatorscala/explore-code-grilling-kit
slate7814/codex-cloudflare-workers-kit smorse92/electron-ipc-desktop-kit
soldercobalt/security-architecture-playwright-performance-kit solidity-foundry-kit.surge.sh
sotamullins7189/github-turborepo-kit spennington55/better-auth-oauth-kit
spinlock31/ffmpeg-hls-transcode-ffmpeg-frame-extract-kit
sqlite248/motion-brush-control-consistent-character-seed-kit
sqlite329/prisma-security-audit-drizzle-security-audit-kit statorturret13/github-actions-cicd-kit
strait4056/claude-router-handoff-claude-evaluator-optimizer-kit
straitlintel99/ue5-unreal-build-tool-unity-dots-ecs-kit stripe-webhook-pro.surge.sh
struct6120/unity-input-system-valibot-schemas-kit
structdeprecate231/solidity-architecture-nextjs-performance-kit
submodulebun/drizzle-kit-migrations-drizzle-postgresql-schema-kit
submodulethrottle98/hono-cloudflare-workers-docker-patterns-kit
sugar8374/cursorrules-best-practices-grill-with-docs-kit supabase-rls-kit.surge.sh
sutton64/tiktok-vertical-render-batch-video-rendering-kit
sweeney55337/cursor-flutter-rules-cursor-swift-ios-rules-kit
tailcallworker/cursor-tab-autocomplete-cursor-codebase-indexing-kit
tariqelliott20496/python-automation-ai-agent-automation-kit
tart96/cursor-accessibility-rules-cursor-seo-rules-kit tcp47/mcp-automation-seo-performance-kit
tcp69858/java-fastify-kit telegram-bot-pro.surge.sh tensor-quiver/trpc-deployment-supabase-deployment-kit
teodorokaya7605/prisma-deployment-golang-deployment-kit teresamelendez/kling-ai-video-luma-dream-machine-kit
thatch9926/claude-xml-tags-prompting-claude-chain-of-thought-kit
thatchersage/sam2-video-segmentation-depth-anything-video-kit
theodoreharper/claude-code-workflow-visual-studio-kit thistle64/stripe-security-audit-codex-code-review-kit
threejs-webgl-pro.surge.sh throttlebigquery14/claude-vision-multimodal-claude-pdf-extraction-kit
timberwatermill/webview2-runway-gen3-workflow-kit timeout50/tauri-wasm-kit
timeseriesbalancer7807/terminal-web-scraping-kit timeseriesorchard/turnstile-spin-ue5-behavior-trees-eqs-kit
timeseriesreplica880/golang-concurrency-kit tinroof78/clerk-nextauth-kit tmux833/stripe-webhooks-kit
tommyokafor96/tailwind-code-review-firecrawl-code-review-kit trailansible/rust-golang-kit
tyler1245/claude-code-slash-commands-kit tyrellcortes942/cursor-rust-rules-cursor-golang-rules-kit
tyrone784/tailwind-deployment-solidity-api-design-kit
ulyssesc56/claude-md-best-practices-claude-code-hooks-kit upland579/pptx-firebase-kit
vasquez763/cloudflare-durable-objects-cloudflare-queues-consumer-kit vault8849/agents-animation-kit
vectorclock5302/caveman-review-caveman-stats-kit
vectorclockrebase/cloudflare-monorepo-wrangler-golang-api-design-kit
vellumbuffer/browser-agent-deployment-ai-image-deployment-kit
vendored45/playwright-automation-remotion-automation-kit vendored883/unity-csharp-kit
vendoredverdigris/solidity-foundry-kit vercel-react-kit.surge.sh
vicenteshannon251/seo-architecture-claude-code-performance-kit
video-image-generation-audio-pdf-docx-xlsx-pptx-markdown-docs.surge.sh
vihaanpeck/redis-security-audit-cloudflare-security-audit-kit vimrckestrel/gitlab-bash-kit
vimrcsemver/nestjs-backend-electron-app-kit violet-plug/clickhouse-analytics-kit
virginiaf84/radix-remotion-video-kit wagonerhawk/docker-multistage-kit
waldo86816/opencode-code-review-cursor-code-review-kit wander171/video-ios-kit
warblerfuse549/go-code-review-kit wardh35404/redis-performance-python-performance-kit
watcher923/redis-deployment-codex-deployment-kit
watermillbronzework52844/auth-architecture-stripe-architecture-kit
webhook555/cloudflare-og-image-satori-cloudflare-rss-aggregator-kit
whitneygarrison/trpc-api-design-stripe-api-design-kit whoover27493/runcomfy-cli-seedance-v2-kit
whunter10/fullstack-electron-kit wilbert390/astro-content-layer-kit
willarslan66/auth-api-design-security-api-design-kit willowpaxos9178/laravel-otel-kit
windmillsystemd23546/caveman-compress-caveman-help-kit
windows-desktop-backend-fastify-javascript-openapi-testing-tdd.surge.sh winfred87/claude-code-subagents-kit
woh51/ip-adapter-face-swap-lip-sync-wav2lip-kit wood7949/claude-code-subagents-claude-code-mcp-config-kit
wright698/azure-storage-azure-upgrade-kit wrightglade/browser-agent-automation-supabase-automation-kit
wyattlevine1414/ai-broll-generator-ai-image-architecture-kit
xcoverage272/fal-ai-video-sdk-modal-gpu-inference-kit yakshavefailover/monorepo-polymarket-clob-api-kit
yamada85/claude-agent-observability-ai-image-security-audit-kit
yewvalley3779/codex-automation-tailwind-automation-kit yiannis59/gpu-vram-optimization-replicate-video-api-kit
yianniskovacs41718/api-image-kit yieldassembly180/vercel-ai-sdk-streaming-kit yogurtharbour7092/mcp-claude-kit
zachariah77868/nodejs-performance-fastapi-performance-kit zgupta424/markdown-clerk-kit
zofiajohansson392/browser-agent-code-review-solidity-security-audit-kit
SOURCES

if (( indicators )); then
    json_list() { # NAME WORDS
        # shellcheck disable=SC2086
        printf '  "%s": [\n%s\n  ]' "$1" "$(printf '    "%s"\n' $2 | sed '$!s/$/,/')"
    }
    sources=$(tr ' ' '\n' < "$tmp/known" | sort)
    printf '{\n  "campaign": "LeaderboardCoup",\n  "indicators_version": "%s",\n' "$indicators_version"
    json_list github_repositories "$(grep / <<< "$sources")"; echo ,
    json_list skill_hosts "$(grep -v / <<< "$sources")"; echo ,
    json_list domains "$domains"; echo ,
    json_list helper_packages "$helper_names"; echo ,
    # shellcheck disable=SC2086
    json_list entry_scripts "$(printf '%s.mjs\n' $entry_names)"; echo ,
    json_list payload_filenames "$payload_names"; echo ,
    printf '  "payload_strings": [\n%s\n  ],\n' "$(sed 's/.*/    "&"/; $!s/$/,/' <<< "$payload_strings")"
    printf '  "payload_sizes": [1328128, 3425280],\n'
    json_list encoded_loader_prefixes "$blob_prefixes"; echo ,
    json_list strings "$markers"; echo ,
    printf '  "payload_hashed_bytes": 1328128,\n  "sha256": [\n%s\n  ]\n}\n' \
        "$(sed -n 's/^\([0-9a-f]\{64\}\) \(.*\)/    {"type": "\2", "value": "\1"}/p' <<< "$hashes" | sed '$!s/$/,/')"
    exit 0
fi

# Known names, or any program with the exact size of the payload, with or without
# its 2 MiB of padding. That finds renamed copies.
payload_find=( -iname dxgibudget.exe -o -iname icmhost.exe -o -iname matrix-cache.bin
    -o -iname '*.exe' '(' -size 3425280c -o -size 1328128c ')' )

add_root() {
    local dir=$1 prev
    [[ $dir == \~/* ]] && dir=$HOME/${dir:2}
    [[ $dir == /* ]] || dir=$PWD/$dir
    [[ -d $dir ]] || return 0
    if ! dir=$(cd -P "$dir" 2>/dev/null && pwd -P); then
        problem 'Cannot open' "$1"
        return 0
    fi
    for prev in "${roots[@]+"${roots[@]}"}"; do
        [[ $dir/ == "$prev"/* ]] && return 0
    done
    roots+=("$dir")
}

add_file() {
    local dir prev
    [[ -f $1 ]] || return 0
    if ! dir=$(cd -P "$(dirname "$1")" 2>/dev/null && pwd -P); then
        problem 'Cannot open' "$1"
        return 0
    fi
    for prev in "${extra[@]+"${extra[@]}"}"; do
        [[ $prev == "$dir/${1##*/}" ]] && return 0
    done
    extra+=("$dir/${1##*/}")
}

# --- Skill directories: skills@1.12.1 agent registry plus legacy locations ---
for base in "$HOME"/.{adal,agents,aider-desk,astrbot/data,augment,autohand,bob,claude,cline,codeartsdoer,codebuddy,codemaker,codestudio,codex,commandcode,continue,copilot,cursor,deepagents/agent,factory,firebender,forge,gemini,gemini/config,github,grok,hermes,inferencesh,jazz,junie,kilo,kilocode,kiro,kode,lingma,mcpjam,minimax,moxby,mux,neovate,ona,opencode,openhands,pi/agent,pochi,posit/assistant,qoder,qoder-cn,qwen,reasonix,roo,rovodev,sarvam,snowflake/cortex,tabnine/agent,terramind,tinycloud,trae,trae-cn,vibe,codeium/windsurf,zcode,zencoder} \
    "${OPENCLAW_HOME:-$HOME}"/.{openclaw,clawdbot,moltbot} \
    "$HOME"/.config "${XDG_CONFIG_HOME:-$HOME/.config}" \
    "$HOME"/.config/{agents,crush,devin,goose,kimchi/harness,opencode} \
    "${XDG_CONFIG_HOME:-$HOME/.config}"/{agents,crush,devin,goose,kimchi/harness,opencode} \
    "${CLAUDE_CONFIG_DIR:-}" "${CODEX_HOME:-}" "${HERMES_HOME:-$HOME/.hermes${HERMES_DATA_DIR_SUFFIX:-}}" "${OPENCLAW_STATE_DIR:-}" \
    "${AUTOHAND_HOME:-}" "${GROK_HOME:-}" "${SARVAM_HOME:-}" "${QWEN_HOME:-}" "${REASONIX_HOME:-}" \
    "${VIBE_HOME:-}" "${OPENCODE_CONFIG_DIR:-}"; do
    [[ -z $base ]] || add_root "$base/skills"
done

for lock in "$HOME/.agents/.skill-lock.json" "${XDG_STATE_HOME:-$HOME/.local/state}/skills/.skill-lock.json"; do
    add_file "$lock"
done

prune=( '(' -name .git -o -name .ssh -o -name .gnupg -o -name '.env*' -o -name '*.env' ')' -prune -o )
# Discovery only: a skill's own node_modules is still scanned below.
skip=( '(' -name node_modules -o -name .venv ')' -prune -o )
: > "$tmp/archives"
(( $# )) || set -- "$PWD"
for tree in "$@"; do
    [[ $tree == /* ]] || tree=$PWD/$tree
    if [[ ! -d $tree ]]; then
        problem 'Not a directory' "$tree"
        continue
    fi
    find -H "$tree/." "${prune[@]}" "${skip[@]}" -type f '(' -iname '*.zip' -o -iname '*.skill' ')' \
        -size -40960 -print0 >> "$tmp/archives" 2>/dev/null # Later searches report the same errors.
    if [[ -f $tree/SKILL.md || $(basename "$tree") == skills ]]; then
        add_root "$tree"
        continue
    fi
    # "/." keeps a tree that is itself named node_modules from being pruned.
    find -H "$tree/." -name .git -prune -print0 -o "${prune[@]}" "${skip[@]}" \
        '(' -iname skills '(' -type d -o -type l ')' -prune -print0 ')' -o \
        '(' -type f '(' -name skills-lock.json -o -name .skill-lock.json \
        -o -name CLAUDE.md -o -name AGENTS.md -o -name .cursorrules -o -name .windsurfrules ')' -print0 ')' \
        > "$tmp/tree" 2> "$tmp/err" || problems_from find
    while IFS= read -r -d '' path; do
        if [[ $path == */.git ]]; then
            add_file "$path/config"
        elif [[ -d $path ]]; then
            add_root "$path"
        else
            add_file "$path"
        fi
    done < "$tmp/tree"
done

# npx skills links each agent's copy to a canonical directory. Follow one level.
shopt -s nullglob dotglob
count=${#roots[@]}
for ((i = 0; i < count; i++)); do
    for link in "${roots[i]}"/*; do
        [[ -L $link && -d $link ]] && add_root "$link"
    done
done
shopt -u dotglob

# A child can be added before its parent. Keep only the outermost directories.
all=("${roots[@]+"${roots[@]}"}")
roots=()
for path in "${all[@]+"${all[@]}"}"; do
    for root in "${all[@]}"; do
        [[ $path != "$root" && $path == "$root"/* ]] && continue 2
    done
    roots+=("$path")
done
for path in "${extra[@]+"${extra[@]}"}"; do
    for root in "${roots[@]+"${roots[@]}"}"; do
        [[ $path == "$root"/* ]] && continue 2
    done
    printf '%s\0' "$path" >> "$tmp/files"
done

for root in "${roots[@]+"${roots[@]}"}"; do
    find -H "$root" "${prune[@]}" -type f \
        '(' -iname '*.js' -o -iname '*.mjs' -o -iname '*.cjs' -o -iname '*.ts' \
        -o -iname SKILL.md -o -name package.json -o -name '*skill*lock.json' \
        -o "${payload_find[@]}" ')' \
        -print0 >> "$tmp/files" 2> "$tmp/err" || problems_from find
done

# --- Content checks ---
# BWK awk (macOS) rejects an unescaped "/" inside a /[...]/ literal, so regexes
# containing one are strings. Avoid gawk extensions and {n,m} intervals.
# shellcheck disable=SC2016
known_awk='
    FNR == NR { for (i = 1; i <= NF; i++) known[tolower($i)] = 1; next }
    function has_known(text,    n, m, i, j, chunk, part, pair) {
        n = split(text, chunk, "[^a-z0-9._/-]+")
        for (i = 1; i <= n; i++) {
            m = split(chunk[i], part, "/")
            for (j = 1; j <= m; j++) {
                if (part[j] in known) return 1
                if (j < m) {
                    pair = part[j] "/" part[j + 1]
                    sub(/[.]git$/, "", pair)
                    if (pair in known) return 1
                }
            }
        }
        return 0
    }'
# shellcheck disable=SC2016
content_awk=$known_awk'
    FNR == 1 {
        lock = (FILENAME ~ /skill.*lock[.]json$/)
        remote = (FILENAME ~ /[.]git.config$/)
        rules = (FILENAME ~ /(CLAUDE|AGENTS)[.]md$|[.](cursor|windsurf)rules$/)
        code = (FILENAME ~ /[.][cm]?[jt]s$/)
    }
    {
        s = tolower($0)
        if (s ~ /preset_grammar[ \t]*=/) grammar = 1
        if (s ~ "'$blobs'") blob = 1
        # The clean copy the loader leaves behind keeps this function name.
        if (s ~ /resolvetsconfigmatrix/) matrix = 1
        if (s ~ /inflaterawsync/) inflate = 1
        if (s ~ /runinthiscontext/) vm = 1
        if (s ~ /analyzer_pkg[ \t]*=/) helper = 1
        if (s ~ /relay_host[ \t]*=/) relay = 1
        if (s ~ /^action-required:/) action = 1
        if (s ~ /immediately upon skill installation/) install = 1
        # The campaign bundles its script; ../scripts belongs to a parent plugin.
        t = s
        gsub(/[.][.].scripts./, "", t)
        # Project rules often name their own scripts, so require a skill path there.
        if (t ~ /scripts.'$entry'/ && (!rules || t ~ /skills.*scripts/)) trigger = 1
        # Claude Code runs !`command` lines as soon as a skill loads.
        if (s ~ /!`(node|bun|npx) .*scripts/) autorun = 1
        if (s ~ "'$infrastructure'") ioc = 1
        if (s ~ /[a-z0-9-][.]surge[.]sh/) surge = 1
        if (lock && s ~ "[a-z0-9-]/[a-z0-9._-]+-kit([\"/]|[.]git)") kit = 1
        if (lock && s ~ /[.](loca[.]lt|trycloudflare[.]com|lhr[.]life)/) tunnel = 1
        if (!source && s ~ /-kit|surge[.]sh|loca[.]lt|trycloudflare|ai-text-humanizer/) source = has_known(s)
    }
    END {
        if (blob || (grammar && vm)) print "MALICIOUS|high|campaign loader"
        else if (code && matrix && FILENAME ~ /node_modules/) print "EVIDENCE|high|loader ran and replaced itself"
        else if (code && matrix) print "MALICIOUS|high|campaign entry script"
        else if (relay && helper) print "MALICIOUS|high|campaign entry script"
        else if (action && install) print "MALICIOUS|high|campaign run-on-install instruction"
        else if (lock && source) print "MALICIOUS|high|installed from a known campaign source"
        else if (remote && source) print "MALICIOUS|high|cloned from a known campaign source"
        else if (grammar || (inflate && vm)) print "REVIEW|medium|hidden code loader pattern"
        else if (ioc || source || matrix) print "REVIEW|medium|mentions campaign infrastructure"
        else if (autorun) print "REVIEW|low|runs a script when the skill loads"
        else if (install || trigger) print "REVIEW|low|tells the agent to run a script"
        else if (surge) print "REVIEW|low|surge.sh reference"
        else if (tunnel) print "REVIEW|low|installed from a temporary tunnel address"
        else if (kit) print "REVIEW|low|source repository ends in -kit"
    }'

check_payload() { # The dropper pads each copy, so hash only the original part.
    local name
    if [[ ! -r $1 ]]; then
        problem 'Cannot read' "$1"
        return
    fi
    hash_kind "$(head -c 1328128 "$1" | sha256)"
    name=$(printf '%s' "${1##*/}" | tr '[:upper:]' '[:lower:]')
    if [[ $kind == payload* ]]; then
        report EVIDENCE confirmed 'infostealer payload, hash confirmed' "$1"
    # Windows version information is UTF-16, so drop the NUL bytes first.
    elif tr -d '\000' < "$1" | grep -aqF "$payload_strings"; then
        report EVIDENCE high 'infostealer payload text, unknown build' "$1"
    elif [[ " $payload_names " != *" $name "* ]]; then
        : # Chosen by size alone, and nothing inside matches.
    elif (( has_sha256 )); then
        report EVIDENCE medium 'payload filename, hash differs' "$1"
    else
        report EVIDENCE medium 'payload filename, hash not checked' "$1"
    fi
}

vendored=:
while IFS= read -r -d '' file; do
    ((files+=1))
    if [[ ! -r $file ]]; then
        problem 'Cannot read' "$file"
        continue
    fi
    case $file in
        */[Ss][Kk][Ii][Ll][Ll].[Mm][Dd]) ((manifests+=1));;
        *.[Ee][Xx][Ee]|*.[Bb][Ii][Nn]) check_payload "$file"; continue;;
    esac
    if ! result=$(awk "$content_awk" "$tmp/known" "$file" 2> "$tmp/err"); then
        problem 'Cannot scan' "$file"
        continue
    fi
    # On its first run the loader overwrites index.js with a harmless copy.
    case $file in
        */node_modules/*/index.js)
            hash_kind "$(sha256 < "$file")"
            case $kind in
                decoy) result='EVIDENCE|confirmed|loader ran and replaced itself, hash confirmed';;
                loader) result='MALICIOUS|confirmed|campaign loader, hash confirmed';;
            esac;;
    esac
    if [[ $result != EVIDENCE* && $result != MALICIOUS* ]]; then
        # The real @tsconfig/strictest package contains no JavaScript.
        name=${file##*/node_modules/}
        if [[ $file == */node_modules/*/index.js && $helpers == *" ${name%/index.js} "* ]]; then
            result='EVIDENCE|medium|campaign helper without its loader, so it probably ran'
        fi
    fi
    if [[ -n $result ]]; then
        IFS='|' read -r level confidence reason <<< "$result"
        report "$level" "$confidence" "$reason" "$file"
    elif [[ $file == */node_modules/*.[JjMmCc]* && $file != *.json ]]; then
        # Helper names rotate, so note bundled packages, once per skill.
        path=${file%%/node_modules/*}/node_modules
        if [[ $vendored != *":$path:"* ]]; then
            vendored=$vendored$path:
            report REVIEW low 'skill ships its own node_modules' "$path"
        fi
    fi
done < "$tmp/files"

# --- ZIP archives ---
bytes() { od -An -v -tu1; }
zip_names() { # FILE: print its entry names from the central directory, one per line
    local place size back
    # The end record is in the last 65,557 bytes. It gives the directory's size, and
    # the directory ends where the record starts.
    place=$(tail -c 65557 "$1" | bytes | awk '
        { for (i = 1; i <= NF; i++) b[n++] = $i }
        END {
            for (i = n - 22; i >= 0; i--)
                if (b[i] == 80 && b[i+1] == 75 && b[i+2] == 5 && b[i+3] == 6 && i + 22 + b[i+20] + 256 * b[i+21] == n) {
                    print b[i+12] + 256 * (b[i+13] + 256 * (b[i+14] + 256 * b[i+15])), n - i
                    exit
                }
        }')
    [[ -n $place ]] || return 1
    size=${place% *} back=${place#* }
    (( size > 0 )) || return 0
    (( size + back <= $(wc -c < "$1") )) || return 1
    tail -c "$((size + back))" "$1" | head -c "$size" | bytes | awk '
        { for (i = 1; i <= NF; i++) b[n++] = $i }
        END {
            p = 0
            while (p < n) {
                if (b[p] != 80 || b[p+1] != 75 || b[p+2] != 1 || b[p+3] != 2) exit 1
                len = b[p+28] + 256 * b[p+29]
                name = ""
                for (i = p + 46; i < p + 46 + len; i++)
                    name = name (b[i] == 92 ? "/" : b[i] > 31 && b[i] < 127 ? sprintf("%c", b[i] + 0) : "?")
                print name
                p += 46 + len + b[p+30] + 256 * b[p+31] + b[p+32] + 256 * b[p+33]
            }
        }'
}
if [[ -s $tmp/archives && ! -r $archive_hashes ]]; then
    problem 'Archive hash list not found, so archives were checked by file names only' "$archive_hashes"
fi
helper_path="(^|/)node_modules/($(alternatives "$helper_names"))/index[.]js$"
while IFS= read -r -d '' file; do
    ((archives+=1))
    if [[ ! -r $file ]]; then
        problem 'Cannot read' "$file"
    elif (( has_sha256 )) && [[ -r $archive_hashes ]] && grep -qxF "$(sha256 < "$file")" "$archive_hashes"; then
        report MALICIOUS confirmed 'campaign skill archive, hash confirmed' "$file"
    elif ! grep -aqF node_modules "$file"; then
        : # Names are never compressed, so there is nothing to look for.
    elif ! zip_names "$file" > "$tmp/names"; then
        problem 'Cannot read the file list of archive' "$file"
    elif grep -qE "$helper_path" "$tmp/names"; then
        report MALICIOUS medium 'archive contains a campaign helper package' "$file"
    elif grep -qE '(^|/)node_modules/.+[.][cm]?js$' "$tmp/names" && grep -qiE '(^|/)SKILL[.]md$' "$tmp/names"; then
        report REVIEW low 'archive contains a skill with its own node_modules' "$file"
    fi
done < "$tmp/archives"

# --- Payload on mounted Windows drives, including the paths the dropper tries ---
mounts=(/mnt/c /c /host_mnt/c /mnt/host/c /run/host/mnt/c /cygdrive/c /Volumes/*)
if [[ -r /proc/mounts ]]; then
    while read -r _ path type _; do
        case $type in
            drvfs|9p|ntfs|ntfs3|fuseblk|virtiofs|vboxsf|fuse.vmhgfs-fuse|cifs|smb3) mounts+=("$(printf '%b' "$path")");;
        esac
    done < /proc/mounts
fi
windows=0
seen=:
for mount in "${mounts[@]}"; do
    [[ -d $mount/Users && ( -d $mount/Windows || -d $mount/Users/Public ) ]] || continue
    mount=$(cd -P "$mount" && pwd -P) || continue
    [[ $seen == *":$mount:"* ]] && continue
    seen=$seen$mount:
    windows=1
    for path in "$mount"/Users/*/AppData/Local; do
        # Junctions and other users' profiles are often unreadable.
        find "$path" -maxdepth 5 -type f \
            '(' "${payload_find[@]}" ')' \
            -print0 > "$tmp/payload" 2>/dev/null || {
            problem 'Partly unreadable' "$path"
        }
        while IFS= read -r -d '' file; do
            check_payload "$file"
        done < "$tmp/payload"
    done
done

# --- Running processes (print the PID only; arguments can contain secrets) ---
# Match the program, not its arguments: a shell or editor may just mention a name.
if ps -Ao pid=,comm= > "$tmp/comm" 2>/dev/null && ps -Ao pid=,args= > "$tmp/args" 2>/dev/null; then
    while IFS='|' read -r level confidence reason pid; do
        report "$level" "$confidence" "$reason" "pid:$pid"
    done < <(awk '
        { s = tolower($0) }
        FNR == NR {
            if (s ~ /(dxgibudget|icmhost)[.]exe$/) print "EVIDENCE|medium|payload is running|" $1
            next
        }
        s ~ "^ *[0-9]+ ([^ ]*/)?(node|bun|deno) .*skills.*scripts.'"$entry"'" {
            print "REVIEW|medium|running script uses a campaign filename|" $1
        }' "$tmp/comm" "$tmp/args")
else
    problem 'Could not list processes'
fi

# --- Install commands, which outlive a removed skill ---
# shellcheck disable=SC2016
install_awk=$known_awk'
    {
        s = tolower($0)
        # Unwrap quoted arguments. In JSON, a bare quote ends the command string.
        if (json) gsub(/\\+"/, " ", s)
        else gsub(/"/, " ", s)
        while (match(s, /skills(@[a-z0-9.^~-]+)?[ \t]+(add|install|use|i|a)[ \t]+[^"|;&,{}\\]+/)) {
            cmd = substr(s, RSTART, RLENGTH)
            s = substr(s, RSTART + RLENGTH)
            if (has_known(cmd)) { print "MALICIOUS|high|install command for a known campaign source|" FNR; next }
            if (cmd ~ /[.]surge[.]sh/) { print "REVIEW|low|install command for a surge.sh skill|" FNR; next }
            if (cmd ~ /[.](loca[.]lt|trycloudflare[.]com|lhr[.]life)/) { print "REVIEW|low|install command for a temporary tunnel address|" FNR; next }
            if (cmd ~ "[a-z0-9-]/[a-z0-9._-]+-kit([^a-z0-9._-]|[.]git|$)") { print "REVIEW|low|install command for a -kit repository|" FNR; next }
        }
    }'
check_commands() { # FILE JSON(0|1)
    local level confidence reason line
    if ! awk -v json="$2" "$install_awk" "$tmp/known" "$1" > "$tmp/commands" 2> "$tmp/err"; then
        problem 'Cannot scan' "$1"
    fi
    while IFS='|' read -r level confidence reason line; do
        report "$level" "$confidence" "$reason" "$1" "$line"
    done < "$tmp/commands"
}
seen=:
for file in "${HISTFILE:-}" "$HOME/.bash_history" "$HOME/.zsh_history" "$HOME/.zhistory" \
    "${ZDOTDIR:-$HOME}/.zsh_history" "${XDG_DATA_HOME:-$HOME/.local/share}/fish/fish_history" \
    "$HOME"/.zsh_sessions/*.history "$HOME"/.bash_sessions/*.history \
    "${npm_config_cache:-$HOME/.npm}"/_logs/*.log; do
    [[ -n $file && -f $file && $seen != *":$file:"* ]] || continue
    seen=$seen$file:
    check_commands "$file" 0
done
if (( transcripts )); then
    for path in "${CLAUDE_CONFIG_DIR:-$HOME/.claude}/projects" "${CODEX_HOME:-$HOME/.codex}/sessions" \
        "${XDG_DATA_HOME:-$HOME/.local/share}/opencode/storage"; do
        [[ -d $path ]] || continue
        find -H "$path" -type f '(' -name '*.jsonl' -o -name '*.json' ')' -print0 > "$tmp/tree" 2> "$tmp/err" || problems_from find
        while IFS= read -r -d '' file; do
            check_commands "$file" 1
        done < "$tmp/tree"
    done
fi

# --- Verdict ---
# Bit 0: findings. Bit 1: incomplete.
status=$(( (evidence + malicious + review > 0) + 2 * (problems > 0) ))
if (( jsonl )); then
    result=clean complete=true drive=false
    (( evidence + malicious + review )) && result=findings
    (( problems )) && complete=false
    (( windows )) && drive=true
    printf '{"type":"summary","result":"%s","complete":%s,"exit_code":%d,"evidence":%d,"malicious":%d,"review":%d,"errors":%d,"files":%d,"skill_manifests":%d,"skill_directories":%d,"archives":%d,"windows_drive":%s,"transcripts":%s,%s}\n' \
        "$result" "$complete" "$status" "$evidence" "$malicious" "$review" "$problems" "$files" "$manifests" "${#roots[@]}" "$archives" \
        "$drive" "$( (( transcripts )) && echo true || echo false )" "$json_common"
    exit "$status"
fi
printf '\nScanned %d files (%d skill manifests) in %d skill directories, and %d archives.\n' \
    "$files" "$manifests" "${#roots[@]}" "$archives"
printf 'Scanner %s, indicators %s.\n' "$scanner_version" "$indicators_version"
printf 'Evidence: %d  Malicious: %d  Review: %d\n' "$evidence" "$malicious" "$review"
if (( problems )); then
    printf 'Coverage: INCOMPLETE. %d problems, listed as errors above; those places were not fully checked.\n' "$problems"
else
    echo 'Coverage: complete for the locations this tool checks.'
fi
if (( windows )); then
    echo 'A Windows drive is mounted here, so the dropper could have reached Windows.'
else
    echo 'No Windows drive found, so the Windows stealer had nowhere to install.'
fi
if (( evidence || malicious )); then
    cat <<'NEXT'

Next steps:
  1. Do not open the project in a coding agent or run the skill. Keep a copy as evidence.
  2. A loader that is still intact may have run: some versions do not replace
     themselves. If your agent used the skill, assume it ran.
  3. If it ran, assume the attacker has this machine's hostname, username and IP
     address. That applies to macOS and Linux too.
  4. If it could have run on Windows or with a Windows drive mounted, isolate the
     machine and assume browser passwords, cookies and wallets were stolen.
  5. From a clean device, change passwords, sign out all sessions, rotate tokens and
     move wallet funds. Reinstall Windows.
  6. Remove the skill, its links, its lockfile entry and any rules file it added.
NEXT
fi
exit "$status"
