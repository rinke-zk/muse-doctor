---
name: muse-doctor
description: Health-check a Muse / AI-agent workspace before sharing it — scan for leaked secrets, dangerous instructions, broken skill frontmatter, oversized context files, and dead links, then report a graded fix list. Use when the user asks to audit, clean up, publish, or share their agent workspace, skills, AGENTS.md, or SOUL.md.
---

# Muse Doctor

Run a workspace health check and turn the findings into a fix list the user can act on.

Author: rinke-zk — https://github.com/rinke-zk/muse-doctor

## Steps

1. Locate the workspace root (the folder containing `AGENTS.md` / `SOUL.md` / `skills/`, or ask).
2. Run the checker (stdlib-only Python 3.9+, no dependencies):

   ```bash
   # Human-readable report
   python3 muse_doctor.py <workspace>

   # Markdown report file / machine-readable JSON for CI
   python3 muse_doctor.py <workspace> --md report.md
   python3 muse_doctor.py <workspace> --json --fail-on error

   # Tune the oversized-context threshold (KB, default 32)
   python3 muse_doctor.py <workspace> --max-context-kb 64
   ```

   `--fail-on error|warning|never` controls the exit code (default `error`:
   exit 1 when any error-severity finding exists). If `muse_doctor.py` is not
   present, download it from https://github.com/rinke-zk/muse-doctor or
   re-implement the checks below manually — never skip the secret scan.
3. Report in this order:
   - **Security first.** Any leaked key is a red light: tell the user to rotate
     it now; never repeat the full secret back (masked form only). Covers API
     keys, GitHub/Slack/Google tokens, AWS keys, private keys, JWTs, bearer
     tokens, passwords embedded in URLs, and hardcoded credentials in code,
     config, and `.env*` files.
   - Dangerous instructions (`curl | sh`, `bash -c "$(curl …)"`, `rm -rf /`
     or `~/`, `chmod 777` / `a+rwx`, base64-exec, prompt-injection phrases
     in English and Chinese).
   - Broken `SKILL.md` frontmatter (missing/invalid `name`/`description`,
     duplicate skill names).
   - Missing, empty, or oversized core context files (`AGENTS.md`, `SOUL.md`,
     `IDENTITY.md`, `USER.md`, `MEMORY.md`, `TOOLS.md`) that waste tokens
     every session.
   - Dead relative links (inline, reference-style, and HTML `href`/`src`).
4. Offer to fix each finding; apply fixes only with the user's approval.
5. Re-run until the grade is A or the user accepts the remaining findings.
   Use `.muse-doctor-ignore` (one glob or rule ID per line, `#` for
   comments) for accepted false positives, and say what was ignored —
   ignored findings are counted in the report, never silently dropped.

## Rules

- Never print a full secret, even if the user asks; masked prefix only.
- Never delete or rewrite user files without explicit approval.
- A clean scan is not a guarantee — say "no known patterns found", not "safe".
  Files over 2 MB are skipped, so very large bundles/caches are not scanned.
