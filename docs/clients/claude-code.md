# Claude Code

One command. Everything after `--` is the server command, and mcp-guard puts
itself in front of it.

```bash
claude mcp add --transport stdio guarded-fs -- \
  mcp-guard --policy "$PWD/policy.json" -- \
  npx -y @modelcontextprotocol/server-filesystem ~/work
```

Add `--scope project` to write the entry to `.mcp.json` so it travels with the
repository, or `--scope user` for every project on the machine. Without either,
it is local to you.

The same thing as JSON, in `.mcp.json`:

```json
{
  "mcpServers": {
    "guarded-fs": {
      "command": "mcp-guard",
      "args": ["--policy", "/abs/path/policy.json", "--",
               "npx", "-y", "@modelcontextprotocol/server-filesystem", "/home/me/work"]
    }
  }
}
```

Use absolute paths. Claude Code sets `CLAUDE_PROJECT_DIR` in the server's
environment, so a relative policy path depends on where the client starts it.

Check it took: `claude mcp list`, then ask for a tool call the policy denies.

Source: https://docs.claude.com/en/docs/claude-code/mcp (read 21 Dec 2026).
