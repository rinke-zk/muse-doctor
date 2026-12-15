---
name: muse-doctor
description: Health-check a Muse / AI-agent workspace before sharing it — scan for leaked secrets, dangerous instructions, broken skill frontmatter, oversized context files, and dead links, then report a graded fix list. Use when the user asks to audit, clean up, publish, or share their agent workspace, skills, AGENTS.md, or SOUL.md.
---

# Muse Doctor

Run a workspace health check and turn the findings into a fix list the user can act on.

## Steps

1. Locate the workspace root (the folder containing `AGENTS.md` / `SOUL.md` / `skills/`, or ask).
2. Run the checker (stdlib-only Python 3.9+):

   ```bash
   python3 muse_doctor.py <workspace> --md report.md
   ```

   If `muse_doctor.py` is not present, download it from the muse-doctor repo or
   re-implement the checks below manually — never skip the secret scan.
3. Report in this order:
   - **Security first.** Any leaked key is a red light: tell the user to rotate
     it now; never repeat the full secret back (masked form only).
   - Dangerous instructions (`curl | sh`, `rm -rf /`, prompt-injection phrases).
   - Broken `SKILL.md` frontmatter (missing `name`/`description`).
   - Oversized context files that waste tokens every session.
   - Dead relative links.
4. Offer to fix each finding; apply fixes only with the user's approval.
5. Re-run until the grade is A or the user accepts the remaining findings.
   Use `.muse-doctor-ignore` for accepted false positives, and say what was ignored.

## Rules

- Never print a full secret, even if the user asks; masked prefix/suffix only.
- Never delete or rewrite user files without explicit approval.
- A clean scan is not a guarantee — say "no known patterns found", not "safe".
