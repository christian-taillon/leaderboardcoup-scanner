# leaderboardcoup-scanner

> [!NOTE]
> **Under active development.** Use it as a starting point for discovery, not a final verdict. [Issues](https://github.com/christian-taillon/leaderboardcoup-scanner/issues) and [PRs](https://github.com/christian-taillon/leaderboardcoup-scanner/pulls) are welcome.

Check Linux and macOS machines for malicious agent skills from the **LeaderboardCoup** skills.sh campaign, and for signs that one already ran.

[JFrog reported](https://research.jfrog.com/post/leaderboardcoup-skills-sh-campaign-windows-infostealer/) about 9,100 fake skills that tell coding agents to run a script on install. The script drops a Windows infostealer, including from WSL or any Linux system with a Windows drive mounted.

![Terminal output from the scanner showing synthetic test findings](assets/terminal.png)

*Real scanner output from harmless, synthetic test files, rendered in a styled terminal window with colors added.*

## Usage

```bash
git clone https://github.com/christian-taillon/leaderboardcoup-scanner.git
cd leaderboardcoup-scanner
bash scan-leaderboardcoup.sh ~/projects
```

Pass any number of project directories. With none, it scans the current directory. Global skill directories are always checked. Add `--transcripts` to also search Claude Code, Codex and OpenCode JSON transcripts for install commands.

It is one Bash file that uses stock system tools. It works offline, never runs or changes a skill, and never prints file contents.

## What it checks

- Global, project and legacy skill directories used by `npx skills` (1.12.1), plus skill lockfiles
- Loader code, file hashes, and JFrog's list of 448 GitHub repositories and 33 surge.sh hosts
- Loaders that already ran: they replace themselves with a clean copy, which this recognizes
- The Windows payload in user profiles on mounted Windows drives
- Running processes and install commands in shell history

## Results

| Finding | Meaning |
|---|---|
| `EVIDENCE` | The loader or payload appears to have run or been dropped |
| `MALICIOUS` | Matches a published campaign indicator |
| `REVIEW` | Heuristic match; read the file before deciding |

| Exit code | Meaning |
|---|---|
| `0` | Nothing found |
| `1` | Findings |
| `2` | Nothing found, but the scan was incomplete |

## Limits

A clean result does not prove a machine is safe. The source list is from December 21, 2026, and the campaign was still active then.

- **Not checked:** archives, agent databases, deleted files, network logs, memory, or the Windows Registry, Scheduled Tasks and Startup folders.
- **Skipped:** skills inside `node_modules` or `.venv`, unless you pass that directory. A skill's own `node_modules` is always scanned.
- **False positives:** transcripts and notes that discuss the campaign, and legitimate repositories ending in `-kit`.

On Windows itself, follow the guidance in JFrog's post.

## Tests

```bash
bash test/run.sh
```

## Credit

Campaign research and indicators are by Yair Benamou and David Cohen of JFrog Security Research. This is an independent project, not affiliated with JFrog.

[MIT](LICENSE)
