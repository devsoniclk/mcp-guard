# Clients

mcp-guard is a stdio proxy: your client starts it instead of starting the
server, and it starts the server itself. Every client below therefore needs the
same two things, a command and its arguments.

Nothing here is client-specific in mcp-guard's own code. The differences are
only where the file lives and what the keys are called.

| Client | Where the config lives | Verified |
|---|---|---|
| [Claude Code](claude-code.md) | `claude mcp add`, or `.mcp.json` | 21 Dec 2026, docs.claude.com |
| [Claude Desktop](claude-desktop.md) | `claude_desktop_config.json` | 21 Dec 2026, modelcontextprotocol.io |
| [Cursor](cursor.md) | `mcp.json` | 21 Dec 2026, cursor.com/docs |
| [VS Code](vscode.md) | workspace `mcp.json` | 21 Dec 2026, code.visualstudio.com |
| [Codex CLI](codex-cli.md) | `codex mcp add`, or `~/.codex/config.toml` | 21 Dec 2026, developers.openai.com |
| [Cline](cline.md) | `cline_mcp_settings.json` | 21 Dec 2026, docs.cline.bot |
| [Zed](zed.md) | `settings.json`, `context_servers` | 21 Dec 2026, zed.dev |

Verified means the configuration shape on that page was read on that date. It
does not mean every client version was tested here. If a client changes its
format, the date on its page is what to check.

Each page uses the same example: the filesystem server, wrapped, with
`examples/policy.json`.
