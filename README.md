# 🩺 muse-doctor

**Health-check your Muse / AI-agent workspace before you share it.**
**给你的 Muse / AI 智能体工作区做体检，分享之前先查一遍。**

[![CI](https://github.com/yangyangzhikai5-sys/muse-doctor/actions/workflows/ci.yml/badge.svg)](https://github.com/yangyangzhikai5-sys/muse-doctor/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](LICENSE)
[![Python 3.9+](https://img.shields.io/badge/python-3.9%2B-blue.svg)](https://www.python.org/)
![Dependencies: none](https://img.shields.io/badge/dependencies-none-brightgreen.svg)

Your agent's workspace is code now: `AGENTS.md`, `SOUL.md`, `MEMORY.md`, and a
folder of `SKILL.md` files. People paste skills from the internet, stuff secrets
into notes, and let context files balloon until every session burns tokens.
**muse-doctor** scans it all in one command and gives you a graded fix list —
no dependencies, stdlib-only Python.

智能体的工作区就是代码：`AGENTS.md`、`SOUL.md`、`MEMORY.md` 加一堆
`SKILL.md`。网上抄来的技能、随手记下的密钥、越写越长的上下文文件，
都在悄悄埋雷。**muse-doctor** 一条命令全扫完，给你一份带评级的修复清单，
零依赖，纯 Python 标准库。

## Quick start / 快速开始

```bash
git clone https://github.com/yangyangzhikai5-sys/muse-doctor.git
cd muse-doctor

# Check any workspace / 检查任意工作区
python3 muse_doctor.py ~/my-agent-workspace

# Try the intentionally broken demo / 试试故意埋雷的示例
python3 muse_doctor.py examples/demo-workspace
```

## See it in action / 实际效果

```text
$ python3 muse_doctor.py examples/demo-workspace
muse-doctor v0.1.0
Grade: F  Total: 50.8/100
Scores: security 0/100  structure 75/100  context 80/100  links 80/100
Findings: 10 errors, 5 warnings

  ERROR secret-github-token docs/demo-credentials.txt:4
    Possible GitHub token detected: ghp_****
    Fix: Remove the secret, rotate it if it was real, and load
         credentials from environment variables or a secret manager.
  ERROR danger-remote-exec docs/unsafe-examples.md:5
    Remote content is piped directly into a shell.
  ERROR skill-description-missing skills/deploy-helper/SKILL.md:1
    SKILL.md frontmatter is missing a non-empty 'description'.
  ...
```

## What it checks / 检查什么

| Area | Checks |
|---|---|
| 🔐 **Security 安全** | Leaked secrets (API keys, GitHub tokens, AWS keys, private keys — always masked in reports), dangerous instructions (`curl \| sh`, `rm -rf /`, `chmod 777`), prompt-injection phrases in skills |
| 🧩 **Structure 结构** | `SKILL.md` YAML frontmatter (`name` / `description` present and well-formed), duplicate skill names |
| 🧠 **Context 上下文** | `AGENTS.md` / `SOUL.md` / `IDENTITY.md` / `USER.md` / `MEMORY.md` / `TOOLS.md` missing, empty, or oversized (token waste every session) |
| 🔗 **Links 链接** | Dead relative links in Markdown |

Every finding carries a rule ID, severity, `file:line`, and a concrete fix.
每条问题都有规则 ID、严重程度、`文件:行号` 和具体修复建议。

## Scoring / 评分

Four sub-scores (Security / Structure / Context / Links), each 0–100 and fully
traceable to individual rules. **A security error caps the grade at F** — a
leaked key is not averaged away by tidy formatting.

四个分项分（安全 / 结构 / 上下文 / 链接），每分都可追溯到具体规则。
**安全出现 error 直接评级 F**——泄露的密钥不会被整齐的排版平均掉。

## Options / 选项

```bash
python3 muse_doctor.py [path] [--json] [--md report.md] \
    [--fail-on error|warning|never] [--max-context-kb 32]
```

- `--json` — machine-readable report for CI / 机器可读报告，适合 CI
- `--md report.md` — write a Markdown report / 写出 Markdown 报告
- `--fail-on` — exit code policy for CI gates / CI 门禁退出码策略
- `--max-context-kb` — oversized-context threshold / 上下文体积阈值

Accepted false positives go in `.muse-doctor-ignore` (one glob or rule ID per
line, `#` for comments) — ignored findings are counted and disclosed, never
silently dropped.
误报写进 `.muse-doctor-ignore`（每行一个 glob 或规则 ID），被忽略的问题
会计数并明示，绝不悄悄吞掉。

## Use it as a Muse skill / 当作 Muse 技能用

Copy [`skills/muse-doctor/SKILL.md`](skills/muse-doctor/SKILL.md) into your
agent's skills folder, or paste it into chat and say *"run muse-doctor on my
workspace"*. Your agent will scan, report security issues first, and offer fixes.
把 [`skills/muse-doctor/SKILL.md`](skills/muse-doctor/SKILL.md) 放进智能体的
技能目录，或直接粘贴到对话里说“给我的工作区做个体检”。

Starter templates live in [`templates/`](templates/): a lean `AGENTS.md` and
`SOUL.md` that pass the doctor with room to spare.
[`templates/`](templates/) 里有精简版 `AGENTS.md` / `SOUL.md` 模板。

## CI gate / CI 门禁

```yaml
- name: Doctor your agent workspace
  run: |
    git clone --depth 1 https://github.com/yangyangzhikai5-sys/muse-doctor.git /tmp/muse-doctor
    python3 /tmp/muse-doctor/muse_doctor.py . --fail-on error
```

## Honest limits / 说实话

- Pattern-based scanning catches known secret shapes, not everything. A clean
  scan means "no known patterns found", not "safe". Rotate any key that ever
  touched a shared file.
- 基于模式匹配，只能抓已知形态的密钥。扫干净 ≠ 绝对安全；凡是进过共享
  文件的密钥，都应该轮换。
- Not affiliated with Meta. 独立社区项目，与 Meta 无关。

## Contributing / 参与

New rule ideas, false-positive reports, and translations are welcome — open an
issue with a minimal example workspace that reproduces it.
欢迎新规则想法、误报反馈和翻译——开 issue 时附一个能复现的最小示例。

## License

[MIT](LICENSE)
