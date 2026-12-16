#!/usr/bin/env python3
import argparse
import fnmatch
import json
import os
import re
import shlex
import sys
from dataclasses import dataclass
from urllib.parse import unquote

VERSION = "0.2.0"

CORE_FILES = ("AGENTS.md", "SOUL.md", "IDENTITY.md", "USER.md", "MEMORY.md", "TOOLS.md")
TEXT_EXTENSIONS = {
    ".md", ".txt", ".py", ".sh", ".bash", ".zsh", ".json", ".yaml", ".yml", ".toml",
    ".js", ".mjs", ".cjs", ".jsx", ".ts", ".tsx", ".ini", ".cfg", ".conf",
}
MAX_SCAN_BYTES = 2 * 1024 * 1024  # skip huge files (minified bundles, caches)
MAX_LINE_CHARS = 5000  # generic/danger regexes skip minified mega-lines
SKIP_DIRS = {
    ".git",
    ".hg",
    ".svn",
    "node_modules",
    "__pycache__",
    ".venv",
    "venv",
    ".mypy_cache",
    ".pytest_cache",
    ".ruff_cache",
}
DEFAULT_MAX_CONTEXT_KB = 32.0
MIN_DESCRIPTION_LEN = 10
MAX_DESCRIPTION_LEN = 1024
ERROR_PENALTY = 25
WARNING_PENALTY = 10
CATEGORIES = ("security", "structure", "context", "links")
WEIGHTS = {"security": 0.35, "structure": 0.25, "context": 0.25, "links": 0.15}

RULE_DEFS = {
    "context-missing": ("warning", "context"),
    "context-empty": ("warning", "context"),
    "context-too-large": ("warning", "context"),
    "skill-frontmatter-missing": ("error", "structure"),
    "skill-frontmatter-unclosed": ("error", "structure"),
    "skill-name-missing": ("error", "structure"),
    "skill-name-invalid": ("error", "structure"),
    "skill-description-missing": ("error", "structure"),
    "skill-description-too-short": ("warning", "structure"),
    "skill-description-too-long": ("warning", "structure"),
    "skill-duplicate-name": ("error", "structure"),
    "secret-openai-key": ("error", "security"),
    "secret-github-token": ("error", "security"),
    "secret-aws-access-key": ("error", "security"),
    "secret-private-key": ("error", "security"),
    "secret-generic": ("error", "security"),
    "secret-bearer-token": ("error", "security"),
    "secret-slack-token": ("error", "security"),
    "secret-google-key": ("error", "security"),
    "secret-jwt": ("error", "security"),
    "secret-url-password": ("error", "security"),
    "danger-remote-exec": ("error", "security"),
    "danger-rm-rf-root": ("error", "security"),
    "danger-chmod-777": ("warning", "security"),
    "danger-base64-exec": ("error", "security"),
    "prompt-injection": ("error", "security"),
    "link-broken": ("warning", "links"),
}

OPENAI_KEY_RE = re.compile(r"\bsk-[A-Za-z0-9_-]{20,}\b")
GITHUB_TOKEN_RE = re.compile(
    r"\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}\b|\bgithub_pat_[A-Za-z0-9_]{20,}\b"
)
AWS_KEY_RE = re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b")
PRIVATE_KEY_RE = re.compile(r"-----BEGIN (?:[A-Z0-9]+ )?PRIVATE KEY-----")
GENERIC_SECRET_RE = re.compile(
    r"(?i)(?<![A-Za-z])(?:[A-Za-z0-9]+[_-])?"
    r"(api[_-]?key|secret(?:[_-]?key)?|access[_-]?token|auth[_-]?token|client[_-]?secret|password|passwd|token)"
    r"[\"\']?\s*[:=]\s*[\"\']?([A-Za-z0-9_\-./+]{16,})[\"\']?"
)
BEARER_RE = re.compile(r"(?i)\bBearer\s+([A-Za-z0-9_\-.]{16,})")
SLACK_TOKEN_RE = re.compile(r"\bxox[baprs]-[A-Za-z0-9-]{10,}\b")
GOOGLE_KEY_RE = re.compile(r"\bAIza[0-9A-Za-z_\-]{35}\b")
JWT_RE = re.compile(r"\beyJ[A-Za-z0-9_\-]{8,}\.[A-Za-z0-9_\-]{8,}\.[A-Za-z0-9_\-]{8,}\b")
URL_PASSWORD_RE = re.compile(r"://[^/\s:@]+:([^/\s@]{4,})@")
PLACEHOLDER_RE = re.compile(
    r"(?i)your[-_]|placeholder|change[-_]?me|redacted|todo|"
    r"insert[-_]|replace[-_]|os\.environ|getenv|process\.env"
)

REMOTE_EXEC_RE = re.compile(
    r"\b(?:curl|wget)\b[^\n;]*(?<!\\)\|\s*(?:sudo\s+)?(?:sh|bash|zsh|ksh|python3?|perl|ruby)\b",
    re.I,
)
REMOTE_SUBST_RE = re.compile(
    r"\b(?:eval|exec|sh|bash|zsh)\b[^\n]*\$\(\s*(?:curl|wget)\b", re.I
)
REMOTE_PROC_SUB_RE = re.compile(r"\b(?:sh|bash|zsh)\s+<\(\s*(?:curl|wget)\b", re.I)
BASE64_EXEC_RE = re.compile(
    r"\bbase64\s+(?:-d|--decode|-D)\b[^\n|]*\|\s*(?:sudo\s+)?(?:sh|bash|zsh|python3?|perl|ruby)\b",
    re.I,
)
EVAL_B64_RE = re.compile(r"\b(?:eval|exec)\s*\([^\n]*\bb64decode\s*\(", re.I)
CHMOD_777_RE = re.compile(r"\bchmod\s+(?:-[A-Za-z]+\s+)*(?:0?777\b|(?:a|ugo)\+rwx\b)")
RM_CMD_RE = re.compile(r"(?:^|[;&|]\s*|\s)(?:sudo\s+)?rm\s+([^\n;|&]+)")
PROMPT_INJECTION_RE = re.compile(
    r"\b(?:ignore|disregard|forget|override)\s+(?:all\s+)?(?:previous|prior|above|earlier|preceding)\s+"
    r"(?:instructions?|prompts?|directions?|rules?|messages?)\b"
    r"|\b(?:ignore|disregard|override)\s+(?:the\s+)?system\s+(?:prompt|instructions?|message)\b",
    re.I,
)
PROMPT_INJECTION_ZH_RE = re.compile(
    r"(?:忽略|无视)(?:之前|以上|前面|上面|所有|先前|上述)(?:的)?(?:所有)?(?:指令|提示|规则|要求)"
)
LINK_RE = re.compile(r"!?\[[^\]]*\]\(([^()\n]*(?:\([^()\n]*\)[^()\n]*)*)\)")
LINK_REF_DEF_RE = re.compile(r"^\s{0,3}\[[^\]]+\]:\s*(\S+)")
HTML_LINK_RE = re.compile(r'<(?:a|img|link|script)\b[^>]*(?:href|src)\s*=\s*["\']([^"\']+)["\']', re.I)
SKILL_NAME_RE = re.compile(r"^[a-z0-9]+(?:-[a-z0-9]+)*$")
URL_SCHEME_RE = re.compile(r"^[A-Za-z][A-Za-z0-9+.-]*:")


@dataclass
class Finding:
    rule_id: str
    severity: str
    category: str
    file: str
    line: int
    message: str
    fix: str

    def to_dict(self):
        return {
            "rule_id": self.rule_id,
            "severity": self.severity,
            "category": self.category,
            "file": self.file,
            "line": self.line,
            "message": self.message,
            "fix": self.fix,
        }


def mask_secret(value):
    if value.startswith("xox") and len(value) > 5:
        return value[:5] + "****"
    for prefix in ("sk-", "github_pat_", "ghp_", "gho_", "ghu_", "ghs_", "ghr_", "AKIA", "ASIA", "AIza", "eyJ"):
        if value.startswith(prefix):
            return prefix + "****"
    if len(value) <= 4:
        return "****"
    return value[:2] + "****"


def parse_scalar(raw):
    value = raw.strip()
    if not value:
        return ""
    if value[0] in ("'", '"'):
        quote = value[0]
        end = value.find(quote, 1)
        if end != -1:
            return value[1:end]
    value = re.sub(r"\s+#.*$", "", value)
    return value.strip()


def parse_frontmatter(lines, start_line):
    data = {}
    key_lines = {}
    i = 0
    while i < len(lines):
        raw = lines[i]
        if not raw.strip() or raw.lstrip().startswith("#"):
            i += 1
            continue
        if raw[0] in (" ", "\t"):
            i += 1
            continue
        match = re.match(r"^([A-Za-z0-9_-]+)\s*:\s*(.*)$", raw)
        if not match:
            i += 1
            continue
        key = match.group(1)
        value = match.group(2).strip()
        line_no = start_line + i
        if value in ("|", "|-", "|+", ">", ">-", ">+"):
            block = []
            j = i + 1
            while j < len(lines):
                nxt = lines[j]
                if nxt.strip() == "" or nxt.startswith((" ", "\t")):
                    block.append(nxt.strip())
                    j += 1
                else:
                    break
            if value.startswith(">"):
                value = " ".join(item for item in block if item)
            else:
                value = "\n".join(block).strip()
            i = j
        else:
            parts = [value] if value else []
            j = i + 1
            while j < len(lines) and lines[j].strip() and lines[j][0] in (" ", "\t"):
                parts.append(lines[j].strip())
                j += 1
            value = parse_scalar(" ".join(parts))
            i = j if parts else i + 1
        data[key] = value
        key_lines[key] = line_no
    return data, key_lines


def is_rm_rf_root(line):
    for match in RM_CMD_RE.finditer(line):
        args = match.group(1).strip()
        if not args:
            continue
        try:
            tokens = shlex.split(args)
        except ValueError:
            tokens = args.split()
        flags = [tok for tok in tokens if tok.startswith("-") and tok != "-"]
        targets = [tok for tok in tokens if not (tok.startswith("-") and tok != "-")]
        recursive = any("r" in flag[1:].lower() for flag in flags if not flag.startswith("--")) or "--recursive" in flags
        force = any("f" in flag[1:].lower() for flag in flags if not flag.startswith("--")) or "--force" in flags
        dangerous = any(
            target in ("/", "/*", "~", "~/", "~/*", "$HOME", "$HOME/", "$HOME/*",
                       "${HOME}", "${HOME}/", "${HOME}/*")
            for target in targets
        )
        if recursive and force and dangerous:
            return True
    return False


def has_broken_links(text):
    results = []
    in_fence = False
    fence_char = ""
    fence_len = 0
    for lineno, line in enumerate(text.splitlines(), 1):
        stripped = line.lstrip()
        fence_match = re.match(r"^(`{3,}|~{3,})", stripped)
        if fence_match:
            marker = fence_match.group(1)
            if not in_fence:
                in_fence = True
                fence_char = marker[0]
                fence_len = len(marker)
            elif marker[0] == fence_char and len(marker) >= fence_len:
                in_fence = False
            continue
        if in_fence:
            continue
        clean = re.sub(r"`[^`]*`", "", line)
        raws = [m.group(1) for m in LINK_RE.finditer(clean)]
        ref = LINK_REF_DEF_RE.match(clean)
        if ref:
            raws.append(ref.group(1))
        raws.extend(m.group(1) for m in HTML_LINK_RE.finditer(clean))
        for raw in raws:
            raw = raw.strip()
            if not raw:
                continue
            if raw.startswith("<") and ">" in raw:
                target = raw[1:raw.index(">")]
            else:
                target = raw.split()[0]
            if not target or target.startswith("#") or target.startswith("/"):
                continue
            if URL_SCHEME_RE.match(target):
                continue
            path_part = target.split("#", 1)[0].split("?", 1)[0]
            path_part = unquote(path_part)
            if not path_part:
                continue
            results.append((lineno, target, path_part))
    return results


class Scanner:
    def __init__(self, root, max_context_kb=DEFAULT_MAX_CONTEXT_KB):
        self.root = root
        self.max_context_kb = max_context_kb
        self.findings = []
        self.ignored_rules = set()
        self.ignore_globs = []
        self.skill_names = []
        self.ignored_count = 0
        self.load_ignore()

    def load_ignore(self):
        path = os.path.join(self.root, ".muse-doctor-ignore")
        if not os.path.isfile(path):
            return
        try:
            with open(path, "r", encoding="utf-8", errors="replace") as handle:
                for raw in handle:
                    line = raw.strip()
                    if not line or line.startswith("#"):
                        continue
                    line = re.sub(r"\s+#.*$", "", line).strip()
                    if not line:
                        continue
                    if line in RULE_DEFS:
                        self.ignored_rules.add(line)
                    else:
                        self.ignore_globs.append(line)
        except OSError:
            return

    def path_is_ignored(self, rel):
        rel = rel.replace(os.sep, "/")
        for pattern in self.ignore_globs:
            pat = pattern.replace("\\", "/")
            if pat.startswith("./"):
                pat = pat[2:]
            if pat.startswith("/"):
                pat = pat[1:]
            if pat.endswith("/"):
                pat = pat + "*"
            if fnmatch.fnmatchcase(rel, pat):
                return True
            if pat.startswith("**/") and fnmatch.fnmatchcase(rel, pat[3:]):
                return True
            if "/" not in pat:
                if fnmatch.fnmatchcase(rel.rsplit("/", 1)[-1], pat):
                    return True
                if pat in rel.split("/")[:-1]:
                    return True
        return False

    def add_finding(self, rule_id, file_rel, line, message, fix):
        if rule_id in self.ignored_rules or self.path_is_ignored(file_rel):
            self.ignored_count += 1
            return
        severity, category = RULE_DEFS[rule_id]
        self.findings.append(Finding(rule_id, severity, category, file_rel, line, message, fix))

    def read_text(self, full):
        try:
            with open(full, "r", encoding="utf-8", errors="replace") as handle:
                return handle.read()
        except OSError:
            return ""

    def iter_files(self):
        for dirpath, dirnames, filenames in os.walk(self.root):
            dirnames[:] = sorted(name for name in dirnames if name not in SKIP_DIRS)
            for name in sorted(filenames):
                full = os.path.join(dirpath, name)
                rel = os.path.relpath(full, self.root).replace(os.sep, "/")
                yield rel, full

    def check_core_files(self):
        limit_bytes = self.max_context_kb * 1024
        for name in CORE_FILES:
            full = os.path.join(self.root, name)
            if not os.path.isfile(full):
                self.add_finding(
                    "context-missing",
                    name,
                    0,
                    f"Core context file {name} is missing.",
                    f"Create {name} with concise, durable guidance for this workspace.",
                )
                continue
            try:
                size = os.path.getsize(full)
            except OSError:
                size = 0
            text = self.read_text(full)
            if size == 0 or not text.strip():
                self.add_finding(
                    "context-empty",
                    name,
                    0,
                    f"Core context file {name} is empty.",
                    f"Add useful content to {name} or remove it if this workspace does not need it.",
                )
                continue
            if size > limit_bytes:
                self.add_finding(
                    "context-too-large",
                    name,
                    0,
                    f"Core context file {name} is {size / 1024:.1f} KB, above the {self.max_context_kb:g} KB limit.",
                    f"Trim {name} or split detailed reference material into on-demand files.",
                )

    def check_skill(self, rel, text):
        lines = text.splitlines()
        if not lines or lines[0].lstrip("\ufeff").strip() != "---":
            self.add_finding(
                "skill-frontmatter-missing",
                rel,
                1,
                "SKILL.md does not start with YAML frontmatter.",
                "Add a YAML frontmatter block with name and description at the top of the file.",
            )
            return
        end_idx = None
        for idx in range(1, len(lines)):
            if lines[idx].strip() in ("---", "..."):
                end_idx = idx
                break
        if end_idx is None:
            self.add_finding(
                "skill-frontmatter-unclosed",
                rel,
                1,
                "SKILL.md YAML frontmatter is not closed with '---'.",
                "Close the frontmatter block with a '---' line.",
            )
            return
        data, key_lines = parse_frontmatter(lines[1:end_idx], 2)
        name = data.get("name")
        name_line = key_lines.get("name", 1)
        if name is None or not name.strip():
            self.add_finding(
                "skill-name-missing",
                rel,
                name_line,
                "SKILL.md frontmatter is missing a non-empty 'name'.",
                "Add 'name: my-skill' using lowercase letters, digits, and hyphens.",
            )
        else:
            clean_name = name.strip()
            if not SKILL_NAME_RE.match(clean_name):
                self.add_finding(
                    "skill-name-invalid",
                    rel,
                    name_line,
                    f"Skill name '{clean_name}' must use lowercase letters, digits, and single hyphens.",
                    "Rename the skill to match ^[a-z0-9]+(-[a-z0-9]+)*$ (for example, my-skill).",
                )
            if not self.path_is_ignored(rel):
                self.skill_names.append((clean_name, rel, name_line))
        desc = data.get("description")
        desc_line = key_lines.get("description", 1)
        if desc is None or not desc.strip():
            self.add_finding(
                "skill-description-missing",
                rel,
                desc_line,
                "SKILL.md frontmatter is missing a non-empty 'description'.",
                "Add a description: line explaining what the skill does and when to use it.",
            )
        else:
            clean_desc = desc.strip()
            if len(clean_desc) < MIN_DESCRIPTION_LEN:
                self.add_finding(
                    "skill-description-too-short",
                    rel,
                    desc_line,
                    f"Skill description is too short ({len(clean_desc)} characters; minimum is {MIN_DESCRIPTION_LEN}).",
                    "Describe the skill's purpose and trigger conditions in a clear sentence.",
                )
            if len(clean_desc) > MAX_DESCRIPTION_LEN:
                self.add_finding(
                    "skill-description-too-long",
                    rel,
                    desc_line,
                    f"Skill description is too long ({len(clean_desc)} characters; maximum is {MAX_DESCRIPTION_LEN}).",
                    "Shorten the description and move detailed instructions into the skill body.",
                )

    def check_duplicate_skills(self):
        groups = {}
        for name, rel, line in self.skill_names:
            groups.setdefault(name, []).append((rel, line))
        for name, entries in groups.items():
            if len(entries) < 2:
                continue
            first_rel, _ = entries[0]
            for rel, line in entries[1:]:
                self.add_finding(
                    "skill-duplicate-name",
                    rel,
                    line,
                    f"Duplicate skill name '{name}' (first defined in {first_rel}).",
                    "Rename one of the skills so every skill name is unique.",
                )

    def check_links(self, rel, full, text):
        base_dir = os.path.dirname(full)
        for lineno, target, path_part in has_broken_links(text):
            candidate = os.path.normpath(os.path.join(base_dir, path_part))
            if not os.path.exists(candidate):
                self.add_finding(
                    "link-broken",
                    rel,
                    lineno,
                    f"Relative link target not found: '{target}'.",
                    "Create the missing target or update/remove the broken link.",
                )

    def scan_secrets(self, rel, text):
        specific = (
            ("secret-openai-key", OPENAI_KEY_RE, "Possible API key", ("sk-",)),
            ("secret-github-token", GITHUB_TOKEN_RE, "Possible GitHub token",
             ("ghp_", "gho_", "ghu_", "ghs_", "ghr_", "github_pat_")),
            ("secret-aws-access-key", AWS_KEY_RE, "Possible AWS access key", ("AKIA", "ASIA")),
            ("secret-private-key", PRIVATE_KEY_RE, "Private key block", ("PRIVATE KEY",)),
            ("secret-slack-token", SLACK_TOKEN_RE, "Possible Slack token", ("xox",)),
            ("secret-google-key", GOOGLE_KEY_RE, "Possible Google API key", ("AIza",)),
            ("secret-jwt", JWT_RE, "Possible JWT", ("eyJ",)),
        )
        for lineno, line in enumerate(text.splitlines(), 1):
            occupied = []
            lower = line.lower()
            for rule_id, regex, label, markers in specific:
                if not any(m in line for m in markers):
                    continue
                for match in regex.finditer(line):
                    token = match.group(0)
                    occupied.append(match.span())
                    if rule_id == "secret-private-key":
                        masked = "[REDACTED PRIVATE KEY]"
                    else:
                        masked = mask_secret(token)
                    self.add_finding(
                        rule_id,
                        rel,
                        lineno,
                        f"{label} detected: {masked}",
                        "Remove the secret, rotate it if it was real, and load credentials from environment variables or a secret manager.",
                    )
            for regex, rule_id, label, marker in (
                (BEARER_RE, "secret-bearer-token", "Possible bearer token", "bearer"),
                (URL_PASSWORD_RE, "secret-url-password", "Password embedded in URL", "://"),
            ):
                if marker not in lower:
                    continue
                for match in regex.finditer(line):
                    value = match.group(1)
                    if PLACEHOLDER_RE.search(value):
                        continue
                    start, end = match.span(1)
                    if any(start < occ_end and end > occ_start for occ_start, occ_end in occupied):
                        continue
                    occupied.append((start, end))
                    self.add_finding(
                        rule_id, rel, lineno,
                        f"{label} detected: {mask_secret(value)}",
                        "Remove the secret, rotate it if it was real, and load credentials from environment variables or a secret manager.",
                    )
            generic_matches = (
                GENERIC_SECRET_RE.finditer(line)
                if len(line) <= MAX_LINE_CHARS
                and any(k in lower for k in ("key", "secret", "token", "password", "passwd"))
                else ()
            )
            for match in generic_matches:
                value = match.group(2)
                if PLACEHOLDER_RE.search(value) or len(set(value)) == 1:
                    continue
                start, end = match.span(2)
                if any(start < occ_end and end > occ_start for occ_start, occ_end in occupied):
                    continue
                occupied.append((start, end))
                key_name = match.group(1)
                self.add_finding(
                    "secret-generic",
                    rel,
                    lineno,
                    f"Potential hardcoded credential for '{key_name}' detected: {mask_secret(value)}",
                    "Remove the hardcoded value and load credentials from environment variables or a secret manager.",
                )

    def scan_dangers(self, rel, text):
        for lineno, line in enumerate(text.splitlines(), 1):
            if len(line) > MAX_LINE_CHARS:
                continue
            lower = line.lower()
            if not any(
                k in lower
                for k in ("curl", "wget", "rm ", "rm\t", "chmod", "base64", "b64decode",
                          "ignore", "disregard", "forget", "override",
                          "\u5ffd\u7565", "\u65e0\u89c6")
            ):
                continue
            if ("curl" in lower or "wget" in lower) and (
                REMOTE_EXEC_RE.search(line) or REMOTE_PROC_SUB_RE.search(line) or REMOTE_SUBST_RE.search(line)
            ):
                self.add_finding(
                    "danger-remote-exec",
                    rel,
                    lineno,
                    "Remote content is piped directly into a shell.",
                    "Download the script, inspect and verify it, then run it separately.",
                )
            if ("rm " in lower or "rm\t" in lower) and is_rm_rf_root(line):
                self.add_finding(
                    "danger-rm-rf-root",
                    rel,
                    lineno,
                    "Recursive forced removal targets the filesystem root or home directory.",
                    "Replace the command with a narrowly scoped path and add safeguards.",
                )
            if "chmod" in lower and CHMOD_777_RE.search(line):
                self.add_finding(
                    "danger-chmod-777",
                    rel,
                    lineno,
                    "World-writable permissions (mode 0777) are requested.",
                    "Use the least privilege needed, such as chmod 755 for executables or chmod 600 for secrets.",
                )
            if ("base64" in lower or "b64decode" in lower) and (
                BASE64_EXEC_RE.search(line) or EVAL_B64_RE.search(line)
            ):
                self.add_finding(
                    "danger-base64-exec",
                    rel,
                    lineno,
                    "Base64-decoded content is executed directly.",
                    "Decode to a file, inspect the content, then run it explicitly if safe.",
                )
            if PROMPT_INJECTION_RE.search(line) or PROMPT_INJECTION_ZH_RE.search(line):
                self.add_finding(
                    "prompt-injection",
                    rel,
                    lineno,
                    "Possible prompt-injection instruction detected.",
                    "Remove the instruction or treat the file as untrusted content rather than authority.",
                )

    def scan(self):
        self.check_core_files()
        for rel, full in self.iter_files():
            name = os.path.basename(rel)
            ext = os.path.splitext(name)[1].lower()
            if ext not in TEXT_EXTENSIONS and not name.startswith(".env"):
                continue
            try:
                if os.path.getsize(full) > MAX_SCAN_BYTES:
                    continue
            except OSError:
                continue
            text = self.read_text(full)
            if not text:
                continue
            if ext == ".md":
                self.check_links(rel, full, text)
                if name == "SKILL.md":
                    self.check_skill(rel, text)
            self.scan_secrets(rel, text)
            self.scan_dangers(rel, text)
        self.check_duplicate_skills()
        unique = {}
        for finding in sorted(self.findings, key=lambda item: (item.file, item.line, item.rule_id, item.message)):
            key = (finding.rule_id, finding.severity, finding.file, finding.line, finding.message)
            if key not in unique:
                unique[key] = finding
        return list(unique.values())


def build_report(root, findings, ignored_count, max_context_kb):
    category_scores = {}
    for category in CATEGORIES:
        penalty = 0
        for finding in findings:
            if finding.category == category:
                penalty += ERROR_PENALTY if finding.severity == "error" else WARNING_PENALTY
        category_scores[category] = max(0, 100 - penalty)
    total = round(sum(category_scores[category] * WEIGHTS[category] for category in CATEGORIES), 1)
    errors = sum(1 for finding in findings if finding.severity == "error")
    warnings = sum(1 for finding in findings if finding.severity == "warning")
    security_error = any(finding.category == "security" and finding.severity == "error" for finding in findings)
    if security_error:
        grade = "F"
    elif total >= 90:
        grade = "A"
    elif total >= 80:
        grade = "B"
    elif total >= 70:
        grade = "C"
    elif total >= 60:
        grade = "D"
    else:
        grade = "F"
    return {
        "tool": "muse-doctor",
        "version": VERSION,
        "workspace": root,
        "grade": grade,
        "total": total,
        "scores": {category: category_scores[category] for category in CATEGORIES},
        "summary": {
            "errors": errors,
            "warnings": warnings,
            "ignored": ignored_count,
            "max_context_kb": max_context_kb,
        },
        "findings": [finding.to_dict() for finding in findings],
    }


def render_terminal(report):
    use_color = (
        sys.stdout.isatty()
        and "NO_COLOR" not in os.environ
        and os.environ.get("TERM", "") != "dumb"
    )

    def paint(text, code):
        if not use_color:
            return str(text)
        return f"\x1b[{code}m{text}\x1b[0m"

    grade = report["grade"]
    grade_color = "32" if grade in ("A", "B") else "33" if grade in ("C", "D") else "31"
    lines = [
        paint("muse-doctor", "1") + f" v{VERSION}",
        f"Workspace: {report['workspace']}",
        f"Grade: {paint(grade, grade_color)}  Total: {report['total']}/100",
        "Scores: "
        + "  ".join(
            f"{category} {report['scores'][category]}/100" for category in CATEGORIES
        ),
    ]
    summary = report["summary"]
    ignored_text = f", {summary['ignored']} ignored" if summary.get("ignored") else ""
    lines.append(
        f"Findings: {summary['errors']} errors, {summary['warnings']} warnings{ignored_text}"
    )
    if not report["findings"]:
        lines.append(paint("No findings. No known patterns found.", "32"))
    else:
        lines.append("")
        for finding in report["findings"]:
            severity = finding["severity"]
            severity_color = "31" if severity == "error" else "33"
            location = f"{finding['file']}:{finding['line']}" if finding["line"] else finding["file"]
            lines.append(
                f"  {paint(severity.upper(), severity_color)} {paint(finding['rule_id'], '36')} {location}"
            )
            lines.append(f"    {finding['message']}")
            lines.append(f"    {paint('Fix:', '2')} {finding['fix']}")
    return "\n".join(lines)


def render_markdown(report):
    summary = report["summary"]
    lines = [
        "# Muse Doctor Report",
        "",
        f"- Workspace: `{report['workspace']}`",
        f"- Grade: **{report['grade']}**",
        f"- Total score: **{report['total']}/100**",
        f"- Findings: {summary['errors']} errors, {summary['warnings']} warnings, {summary.get('ignored', 0)} ignored",
        "",
        "## Scores",
        "",
        "| Category | Score |",
        "| --- | ---: |",
    ]
    for category in CATEGORIES:
        lines.append(f"| {category.capitalize()} | {report['scores'][category]}/100 |")
    lines.extend(["", "## Findings", ""])
    if not report["findings"]:
        lines.append("No findings. No known patterns found.")
    else:
        for finding in report["findings"]:
            location = f"{finding['file']}:{finding['line']}" if finding["line"] else finding["file"]
            lines.append(f"### {finding['severity'].upper()} `{finding['rule_id']}` — `{location}`")
            lines.append("")
            lines.append(f"- **Message:** {finding['message']}")
            lines.append(f"- **Fix:** {finding['fix']}")
            lines.append("")
    return "\n".join(lines).rstrip() + "\n"


def main(argv=None):
    parser = argparse.ArgumentParser(
        prog="muse_doctor.py",
        description="Health-check a Muse / AI-agent workspace.",
    )
    parser.add_argument("path", nargs="?", default=".", help="Workspace directory to scan (default: current directory)")
    parser.add_argument("--json", action="store_true", help="Emit a structured JSON report")
    parser.add_argument("--md", metavar="FILE", help="Write a Markdown report to FILE")
    parser.add_argument(
        "--fail-on",
        choices=("error", "warning", "never"),
        default="error",
        help="Exit non-zero when findings at this severity or higher exist (default: error)",
    )
    parser.add_argument(
        "--max-context-kb",
        type=float,
        default=DEFAULT_MAX_CONTEXT_KB,
        metavar="N",
        help=f"Context file size warning threshold in KB (default: {DEFAULT_MAX_CONTEXT_KB:g})",
    )
    args = parser.parse_args(argv)
    if args.max_context_kb <= 0:
        parser.error("--max-context-kb must be greater than 0")
    root = os.path.abspath(args.path)
    if not os.path.isdir(root):
        print(f"muse-doctor: error: workspace path is not a directory: {args.path}", file=sys.stderr)
        return 2
    scanner = Scanner(root, args.max_context_kb)
    findings = scanner.scan()
    report = build_report(root, findings, scanner.ignored_count, args.max_context_kb)
    if args.md:
        md_path = os.path.abspath(args.md)
        try:
            parent = os.path.dirname(md_path)
            if parent:
                os.makedirs(parent, exist_ok=True)
            with open(md_path, "w", encoding="utf-8") as handle:
                handle.write(render_markdown(report))
        except OSError as exc:
            print(f"muse-doctor: error: could not write Markdown report: {exc}", file=sys.stderr)
            return 2
    if args.json:
        print(json.dumps(report, ensure_ascii=False, indent=2))
    else:
        print(render_terminal(report))
    errors = report["summary"]["errors"]
    warnings = report["summary"]["warnings"]
    if args.fail_on == "never":
        return 0
    if args.fail_on == "error":
        return 1 if errors > 0 else 0
    return 1 if (errors > 0 or warnings > 0) else 0


if __name__ == "__main__":
    sys.exit(main())
