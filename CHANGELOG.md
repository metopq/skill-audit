# Changelog

## v1.0.0 (2026-12-21)
- Initial institutional release: offline static security linter for `SKILL.md`, `CLAUDE.md`, `.cursorrules`, `AGENTS.md`, `mcp.json`, and hook scripts. Detects invisible Unicode/bidi payloads (`SA-UNI-001`), HTML-comment/XML tool poisoning (`SA-CMT-002`), dangerous shell/curl-pipe-bash exfiltration (`SA-CMD-003`), unpinned `npx -y`/`uvx` supply-chain risks (`SA-SUP-004`), wildcard permissions & `autoApprove` (`SA-PERM-005`), secret leaks (`SA-SEC-006`), external symlinks (`SA-FS-007`), Python AST hook hazards (`SA-AST-008`), 0–100 trust scoring, SARIF 2.1.0, CLI, GitHub Action, and stdio MCP server.
