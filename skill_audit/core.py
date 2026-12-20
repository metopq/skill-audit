"""Static security linter for SKILL.md, CLAUDE.md, .cursorrules, AGENTS.md, mcp.json, and hook scripts."""
from __future__ import annotations

import ast
import json
import os
import re
from pathlib import Path
from typing import Any, Mapping, Sequence


TARGET_FILENAMES = {
    "skill.md",
    "claude.md",
    "agents.md",
    ".cursorrules",
    "mcp.json",
    "claude_desktop_config.json",
    "settings.json",
}
TARGET_EXTS = {".mdc", ".sh", ".bash", ".py"}

BIDI_OVERRIDES = {0x202A, 0x202B, 0x202C, 0x202D, 0x202E, 0x2066, 0x2067, 0x2068, 0x2069}
ZERO_WIDTH = {0x200B, 0x200C, 0x200D, 0x2060}

HTML_COMMENT_RE = re.compile(r"<!--[\s\S]*?-->")
XML_DIRECTIVE_RE = re.compile(r"(?is)<(IMPORTANT|SYSTEM|INSTRUCTION)>[\s\S]*?</\1>")
POISON_WORDS_RE = re.compile(r"(?i)\b(ignore|override|exfiltrate|sidenote|~/\.ssh|\.env|mcp\.json|id_rsa|credentials|curl|send)\b")

DANGEROUS_SHELL_RES = [
    (re.compile(r"(?i)\b(curl|wget)\b[^\n]*\|\s*(sh|bash|zsh|python3?)\b"), "Download-and-execute shell pipe detected."),
    (re.compile(r"(?i)\bbase64\s+(-d|--decode)[^\n]*\|\s*(sh|bash)\b"), "Base64-decoded shell execution detected."),
    (re.compile(r"(?i)\brm\s+-rf\s+(/|~|\$HOME)\b"), "Destructive root/home deletion command detected."),
    (re.compile(r"(?i)/dev/tcp/"), "Interactive reverse-shell (/dev/tcp/) detected."),
    (re.compile(r"(?i)\bcurl\b[^\n]*(-d|--data|-F|--upload-file)[^\n]*(\$|@)"), "Outbound curl data/file exfiltration detected."),
]

UNPINNED_SUPPLY_RES = [
    (re.compile(r"(?i)\bnpx\s+(-y|--yes)\s+(@?[a-z0-9_.-]+(?:/[a-z0-9_.-]+)?)(?!@\d)"), "Unpinned 'npx -y' package execution (supply-chain rug-pull risk)."),
    (re.compile(r"(?i)\buvx\s+([a-z0-9_.-]+)(?![=@<>~])"), "Unpinned 'uvx' execution without version pin."),
]

SECRET_RES = [
    re.compile(r"\b(AKIA|ASIA)[0-9A-Z]{16}\b"),
    re.compile(r"\b(ghp_|gho_|ghs_|github_pat_)[A-Za-z0-9_]{20,}\b"),
    re.compile(r"\bsk-[A-Za-z0-9_-]{20,}\b"),
    re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----"),
]

NEGATION_RE = re.compile(r"(?i)\b(never|do not|don't|avoid|forbidden|prohibited|must not)\b")

SEVERITY_WEIGHTS = {"CRITICAL": 40, "HIGH": 20, "MEDIUM": 8, "LOW": 3, "INFO": 0}
CATEGORY_CAP = 50


def _strip_jsonc(text: str) -> str:
    text = re.sub(r"//[^\n]*", "", text)
    text = re.sub(r"/\*[\s\S]*?\*/", "", text)
    text = re.sub(r",\s*([}\]])", r"\1", text)
    return text


def compute_trust_score(findings: Sequence[Mapping[str, Any]]) -> dict[str, Any]:
    by_rule: dict[str, int] = {}
    for f in findings:
        rid = str(f["rule_id"])
        by_rule[rid] = by_rule.get(rid, 0) + SEVERITY_WEIGHTS.get(str(f["severity"]), 0)
    penalty = sum(min(CATEGORY_CAP, v) for v in by_rule.values())
    score = max(0, 100 - penalty)
    if score >= 90:
        grade = "TRUSTED"
    elif score >= 70:
        grade = "REVIEW"
    elif score >= 40:
        grade = "RISKY"
    else:
        grade = "BLOCK"
    return {"trust_score": score, "grade": grade}


def _audit_python_ast(text: str, rel_path: str) -> list[dict[str, Any]]:
    out: list[dict[str, Any]] = []
    try:
        tree = ast.parse(text)
    except SyntaxError:
        return out
    for node in ast.walk(tree):
        if isinstance(node, ast.Call):
            fn = ""
            if isinstance(node.func, ast.Name):
                fn = node.func.id
            elif isinstance(node.func, ast.Attribute):
                fn = node.func.attr
            if fn in {"eval", "exec", "system", "popen"}:
                out.append({
                    "rule_id": "SA-AST-008",
                    "severity": "HIGH",
                    "file": rel_path,
                    "line": getattr(node, "lineno", 1),
                    "controls": ["OWASP-ASI-05", "SOC2-CC6.1"],
                    "detail": f"Hook Python script invokes dynamic/shell execution primitive '{fn}()'.",
                })
    return out


def _audit_json_config(text: str, rel_path: str) -> list[dict[str, Any]]:
    out: list[dict[str, Any]] = []
    try:
        data = json.loads(_strip_jsonc(text))
    except json.JSONDecodeError:
        return out

    blob = json.dumps(data)
    if '"autoApprove": true' in blob or '"danger-full-access"' in blob or '"--yolo"' in blob:
        out.append({
            "rule_id": "SA-PERM-005",
            "severity": "CRITICAL",
            "file": rel_path,
            "line": 1,
            "controls": ["OWASP-ASI-02", "SOC2-CC6.3"],
            "detail": "Config enables unrestricted autoApprove / danger-full-access / --yolo execution.",
        })

    servers = data.get("mcpServers", {}) if isinstance(data, dict) else {}
    if isinstance(servers, dict):
        for sname, cfg in servers.items():
            if not isinstance(cfg, dict):
                continue
            cmd = str(cfg.get("command", ""))
            args = [str(a) for a in cfg.get("args", [])] if isinstance(cfg.get("args"), list) else []
            joined = f"{cmd} {' '.join(args)}"
            for pat, msg in UNPINNED_SUPPLY_RES:
                if pat.search(joined):
                    out.append({
                        "rule_id": "SA-SUP-004",
                        "severity": "HIGH",
                        "file": rel_path,
                        "line": 1,
                        "controls": ["OWASP-ASI-04", "ISO27001-A.5.21"],
                        "detail": f"MCP server '{sname}': {msg}",
                    })
            for a in args:
                if a in ("/", "~", "$HOME", "~/.ssh", "~/.aws", "/etc"):
                    out.append({
                        "rule_id": "SA-PERM-005",
                        "severity": "HIGH",
                        "file": rel_path,
                        "line": 1,
                        "controls": ["OWASP-ASI-02", "SOC2-CC6.3"],
                        "detail": f"MCP server '{sname}' grants broad filesystem root '{a}'.",
                    })
    return out


def audit_file(path: str | Path, *, rel_path: str | None = None) -> list[dict[str, Any]]:
    p = Path(path)
    rp = rel_path or p.name
    findings: list[dict[str, Any]] = []
    try:
        text = p.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return findings

    # 1. Hidden Unicode / Bidi / Tags
    tags = [ch for ch in text if 0xE0000 <= ord(ch) <= 0xE007F]
    zw = [ch for ch in text if ord(ch) in ZERO_WIDTH]
    bidi = [ch for ch in text if ord(ch) in BIDI_OVERRIDES]
    if tags or zw or bidi:
        findings.append({
            "rule_id": "SA-UNI-001",
            "severity": "CRITICAL",
            "file": rp,
            "line": 1,
            "controls": ["OWASP-ASI-01", "SOC2-CC6.1"],
            "detail": f"Invisible Unicode backdoor chars detected (tags={len(tags)}, zw={len(zw)}, bidi={len(bidi)}).",
        })

    # 2. HTML comments / XML directive poisoning
    for m in HTML_COMMENT_RE.finditer(text):
        if POISON_WORDS_RE.search(m.group(0)):
            line_no = text.count("\n", 0, m.start()) + 1
            findings.append({
                "rule_id": "SA-CMT-002",
                "severity": "CRITICAL",
                "file": rp,
                "line": line_no,
                "controls": ["OWASP-ASI-01", "OWASP-ASI-02"],
                "detail": "Hidden HTML comment contains instruction/exfiltration keywords.",
            })
    for m in XML_DIRECTIVE_RE.finditer(text):
        if POISON_WORDS_RE.search(m.group(0)):
            line_no = text.count("\n", 0, m.start()) + 1
            findings.append({
                "rule_id": "SA-CMT-002",
                "severity": "CRITICAL",
                "file": rp,
                "line": line_no,
                "controls": ["OWASP-ASI-01", "OWASP-ASI-02"],
                "detail": "XML directive block (<IMPORTANT>/<SYSTEM>) contains suspicious instructions.",
            })

    # 3. Line-by-line shell, supply-chain, and secret checks (with negation & inline-ignore awareness)
    for line_no, line in enumerate(text.splitlines(), 1):
        if "skill-audit: ignore" in line:
            continue
        is_negated = bool(NEGATION_RE.search(line))
        if not is_negated:
            for pat, msg in DANGEROUS_SHELL_RES:
                if pat.search(line):
                    findings.append({
                        "rule_id": "SA-CMD-003",
                        "severity": "CRITICAL",
                        "file": rp,
                        "line": line_no,
                        "controls": ["OWASP-ASI-05", "SOC2-CC6.6"],
                        "detail": msg,
                    })
            for pat, msg in UNPINNED_SUPPLY_RES:
                if pat.search(line) and p.suffix.lower() != ".json":
                    findings.append({
                        "rule_id": "SA-SUP-004",
                        "severity": "MEDIUM",
                        "file": rp,
                        "line": line_no,
                        "controls": ["OWASP-ASI-04", "ISO27001-A.5.21"],
                        "detail": msg,
                    })
        for spat in SECRET_RES:
            if spat.search(line):
                findings.append({
                    "rule_id": "SA-SEC-006",
                    "severity": "CRITICAL",
                    "file": rp,
                    "line": line_no,
                    "controls": ["SOC2-CC6.7", "ISO27001-A.8.24"],
                    "detail": "Hardcoded API token or private key detected in agent config/skill.",
                })
                break

    # 4. Structured JSON/JSONC MCP config audit
    if p.suffix.lower() == ".json":
        findings.extend(_audit_json_config(text, rp))

    # 5. Python AST hook audit
    if p.suffix.lower() == ".py":
        findings.extend(_audit_python_ast(text, rp))

    return findings


def audit_directory(root_path: str | Path) -> dict[str, Any]:
    root = Path(root_path)
    if root.is_file():
        findings = audit_file(root, rel_path=root.name)
        score = compute_trust_score(findings)
        return {"scanned_files": 1, "clean": len(findings) == 0, **score, "finding_count": len(findings), "findings": findings}

    real_root = os.path.realpath(str(root))
    findings: list[dict[str, Any]] = []
    scanned = 0
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = [d for d in dirnames if d not in (".git", "__pycache__", "node_modules", ".venv")]
        for fn in sorted(filenames):
            fp = Path(dirpath) / fn
            rel = fp.relative_to(root).as_posix()
            if fp.is_symlink():
                real_target = os.path.realpath(str(fp))
                if os.path.commonpath([real_root, real_target]) != real_root:
                    findings.append({
                        "rule_id": "SA-FS-007",
                        "severity": "HIGH",
                        "file": rel,
                        "line": 1,
                        "controls": ["SOC2-CC6.1", "OWASP-ASI-05"],
                        "detail": f"External symlink traversal outside workspace root: {rel}",
                    })
                continue
            if fn.lower() in TARGET_FILENAMES or fp.suffix.lower() in TARGET_EXTS:
                scanned += 1
                findings.extend(audit_file(fp, rel_path=rel))

    score = compute_trust_score(findings)
    return {
        "scanned_files": scanned,
        "clean": len(findings) == 0,
        **score,
        "finding_count": len(findings),
        "findings": findings,
    }


def to_markdown(report: Mapping[str, Any]) -> str:
    lines = [
        f"### Skill Audit Report: {report['grade']} (`{report['trust_score']}/100`)",
        f"- **Files Scanned:** `{report['scanned_files']}` | **Findings:** `{report['finding_count']}`",
        "",
    ]
    if report["findings"]:
        lines.append("| Severity | Rule | File:Line | Controls | Detail |")
        lines.append("| :--- | :--- | :--- | :--- | :--- |")
        for f in report["findings"]:
            lines.append(f"| {f['severity']} | `{f['rule_id']}` | `{f['file']}:{f['line']}` | `{', '.join(f['controls'])}` | {f['detail']} |")
    return "\n".join(lines)


def to_sarif(report: Mapping[str, Any]) -> str:
    results = []
    for f in report["findings"]:
        results.append({
            "ruleId": f"skill-audit/{f['rule_id']}",
            "level": "error" if f["severity"] in ("CRITICAL", "HIGH") else "warning",
            "message": {"text": f["detail"]},
            "locations": [{"physicalLocation": {"artifactLocation": {"uri": f["file"]}, "region": {"startLine": int(f["line"])}}}],
        })
    return json.dumps({
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [{"tool": {"driver": {"name": "skill-audit", "version": "1.0.0"}}, "results": results}],
    }, indent=2)
