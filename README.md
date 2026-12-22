# leaderboardcoup-scanner

> [!NOTE]
> **Under active development.** Use it as a starting point for discovery, not a final verdict. [Issues](https://github.com/christian-taillon/leaderboardcoup-scanner/issues) and [PRs](https://github.com/christian-taillon/leaderboardcoup-scanner/pulls) are welcome.

Check Linux and macOS machines for malicious agent skills from the **LeaderboardCoup** skills.sh campaign, and for signs that one already ran.

[JFrog reported](https://research.jfrog.com/post/leaderboardcoup-skills-sh-campaign-windows-infostealer/) about 10,000 fake skills that tell coding agents to run a script. They came from 33 surge.sh sites and 488 GitHub repositories. JFrog confirmed the malicious loader in 349 of those repositories; the other 139 were deleted before JFrog could check, but match the same pattern. On Windows, or Linux with a Windows drive mounted (including WSL), the script installs an infostealer.

**macOS and Linux are not in the clear.** [Vero](https://www.vero.security/blog/skills-sh-leaderboard-infostealer) and [SafeDep](https://safedep.io/blog/malicious-agent-skills-skills-sh-infostealer) found that recent versions send the hostname, username and IP address from every system.

![Terminal output from the scanner showing synthetic test findings](assets/terminal.png)

*Real scanner output from harmless, synthetic test files, rendered in a styled terminal window with colors added.*

## Usage

```bash
git clone https://github.com/christian-taillon/leaderboardcoup-scanner.git
cd leaderboardcoup-scanner
bash scan-leaderboardcoup.sh ~/projects ~/Downloads
```

Pass any number of directories. With none, it scans the current directory. Global skill directories are always checked. Add `--transcripts` to also search Claude Code, Codex and OpenCode JSON transcripts for install commands.

For Elastic, Splunk or an endpoint tool, `--jsonl` prints one JSON object per line: a `finding` or `error` record for each result, then one `summary`. Every record has the host, user, time, and scanner and indicator versions. If `indicators_version` has changed since a machine was last scanned, scan it again.

To load the indicators into another tool, use [`indicators.json`](indicators.json). The scanner generates it with `--indicators`, so the two always match.

It is one Bash file, plus a list of archive hashes, and uses stock system tools. It works offline, never runs or changes a skill, and never prints file contents.

## What it checks

- Global, project and legacy skill directories used by `npx skills` (1.12.1), plus skill lockfiles
- Loader code, file hashes, and a list of 490 GitHub repositories and 34 surge.sh hosts
- ZIP archives, by JFrog's 3,777 published hashes and by the file names inside them; nothing is extracted
- `CLAUDE.md`, `AGENTS.md`, `.cursorrules` and `.windsurfrules` files that launch the script
- Git remotes that point to a known malicious repository
- Loaders that ran and replaced themselves with a clean copy
- The Windows payload, even if renamed, in user profiles on mounted Windows drives
- Running processes, and install commands in shell history and npm logs

## Results

| Finding | Meaning |
|---|---|
| `EVIDENCE` | The loader or payload appears to have run or been dropped |
| `MALICIOUS` | Matches a known campaign indicator; it may or may not have run |
| `REVIEW` | Heuristic match; read the file before deciding |

| Confidence | Meaning |
|---|---|
| `confirmed` | SHA-256 match |
| `high` | Distinctive campaign code or text, or a published campaign source |
| `medium` | Filename or package name match, or generic loader code |
| `low` | A pattern that legitimate skills also use |

| Exit code | Meaning |
|---|---|
| `0` | Nothing found |
| `1` | Findings |
| `2` | Nothing found, but the scan was incomplete |
| `3` | Findings, and the scan was incomplete |

An incomplete scan could not read some files or directories. The summary says so, and each one is listed as an error.

## Limits

A clean result does not prove a machine is safe. An intact loader does not prove it never ran either: some versions do not replace themselves. The source list was last updated on December 22, 2026, and the campaign was still active then.

- **Not checked:** ZIP files over 20 MB, other archive types, agent databases, deleted files, network logs, memory, or the Windows Registry, Scheduled Tasks and Startup folders.
- **Skipped:** skills inside `node_modules` or `.venv`, unless you pass that directory. A skill's own `node_modules` is always scanned.
- **False positives:** transcripts and notes that discuss the campaign, and legitimate repositories ending in `-kit`.

On Windows itself, follow the guidance in JFrog's post.

## Tests

```bash
bash test/run.sh        # offline, harmless fixtures
bash test/reconcile.sh  # compares detection with JFrog's current lists; also runs daily in CI
```

## Credit

Campaign research and most indicators are by Yair Benamou and David Cohen of [JFrog Security Research](https://research.jfrog.com/post/leaderboardcoup-skills-sh-campaign-windows-infostealer/). More indicators come from [SafeDep](https://safedep.io/blog/malicious-agent-skills-skills-sh-infostealer), [MCPInstall](https://mcpinstall.com/blog/surge-sh-agent-skills-malware), [Vero](https://www.vero.security/blog/skills-sh-leaderboard-infostealer), [OpenSourceMalware](https://opensourcemalware.com/blog/skills-sh-pushing-malware), [Claw Messenger](https://www.clawmessenger.com/blog/skills-sh-leaderboardcoup-malware-audit) and the reporters in [vercel-labs/skills#3088](https://github.com/vercel-labs/skills/issues/3088). The npm log and Git remote checks were inspired by [leaderboardcoup-check](https://github.com/skysht3/leaderboardcoup-check), which also covers native Windows.

This is an independent project, not affiliated with any of them.

[MIT](LICENSE)
