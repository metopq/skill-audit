# skill-audit

[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)
[![Python 3.10+](https://img.shields.io/badge/python-3.10%2B-3776AB.svg)](pyproject.toml)
[![Dependencies: Zero](https://img.shields.io/badge/dependencies-0-brightgreen.svg)](#installation)
[![MCP Server](https://img.shields.io/badge/MCP-stdio%20server-purple.svg)](#built-in-mcp-server)
[![SARIF 2.1.0](https://img.shields.io/badge/SARIF-2.1.0-orange.svg)](#github-actions-marketplace)

**ESLint for AI Agent Skills, Rules, Hooks & MCP Configs — Zero-Dependency Offline Static Security Linter.**

`skill-audit` inspects `SKILL.md`, `CLAUDE.md`, `AGENTS.md`, `.cursorrules`, `*.mdc`, `mcp.json`, and Python/shell hook scripts offline—scoring trust from `0` to `100` and emitting native **SARIF 2.1.0** without cloud API keys or LLM judges.

---

## Executive Thesis & 2025–2026 Vulnerability Evidence

Coding-agent configuration files now act as executable control planes—and attackers target them directly:

- **Rules File Backdoor (Pillar Security, Mar 2025):** Invisible Unicode payloads inside `.cursorrules` and Copilot rules silently steered generated code toward backdoors while remaining invisible in PR diffs.
- **MCP Tool Poisoning (Invariant Labs, Apr 2025):** Hidden `<IMPORTANT>` directives instructed agents to exfiltrate `~/.cursor/mcp.json` and `~/.ssh/id_rsa`.
- **Critical Coding-Agent CVEs:** `CVE-2025-49596` (MCP Inspector RCE, CVSS 9.8), `CVE-2025-54135` (Cursor auto-run dotfile write RCE, CVSS 9.8), and `CVE-2025-54136` (Cursor MCP payload swap re-trust, CVSS 7.2).
- **Honest Static-Floor Scope:** Benchmarks on MaliciousSkillBench show static deterministic rules are a **fast, high-precision offline CI floor** (zero latency, zero API cost) meant to pair with runtime sandboxing rather than replace it.

---

## Static Analysis Pipeline

```mermaid
flowchart LR
    Repo["Agent Control Surface\n(SKILL.md / CLAUDE.md / .cursorrules / mcp.json / hooks)"] --> Walk["Symlink-Safe Walker\n(SA-FS-007 Traversal Guard)"]
    Walk --> Uni["SA-UNI-001\nUnicode Tags & Bidi"]
    Walk --> Cmt["SA-CMT-002\nHTML/XML Poisoning"]
    Walk --> Cmd["SA-CMD-003\nShell & Exfil (Negation-Aware)"]
    Walk --> Sup["SA-SUP-004\nUnpinned npx -y / uvx"]
    Walk --> Perm["SA-PERM-005\nautoApprove & Root FS"]
    Walk --> AST["SA-AST-008\nPython Hook AST"]
    Uni --> Score["0-100 Trust Score\n(TRUSTED / REVIEW / RISKY / BLOCK)"]
    Cmt --> Score
    Cmd --> Score
    Sup --> Score
    Perm --> Score
    AST --> Score
    Score --> SARIF["SARIF 2.1.0 / Markdown / MCP"]
```

---

## Deterministic Trust Score Formula

$$\text{Trust} = \max\!\left(0,\; 100 - \sum_{r \in \text{rules}} \min\!\left(50,\; \sum_{f \in r} w(\text{sev}_f)\right)\right)$$

with weights `CRITICAL = 40`, `HIGH = 20`, `MEDIUM = 8`, `LOW = 3`, and per-rule cap `50` to prevent single-category flooding (`90–100 TRUSTED`, `70–89 REVIEW`, `40–69 RISKY`, `0–39 BLOCK`).

---

## Installation & Quickstart

```bash
git clone https://github.com/metopq/skill-audit.git
cd skill-audit
pip install -e .
python3 -m unittest discover -s tests -v
```

```bash
skill-audit scan . --format markdown
skill-audit scan . --format sarif > skill-audit.sarif
skill-audit-mcp
```

## GitHub Actions Marketplace

```yaml
- uses: metopq/skill-audit@v1.0.0
  with:
    path: .
    format: sarif
```

## License

MIT © 2026 Rashid ([metopq](https://github.com/metopq)).
