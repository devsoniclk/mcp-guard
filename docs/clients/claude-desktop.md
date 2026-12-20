# Claude Desktop

Edit `claude_desktop_config.json` and restart the app.

| OS | Path |
|---|---|
| macOS | `~/Library/Application Support/Claude/claude_desktop_config.json` |
| Windows | `%APPDATA%\Claude\claude_desktop_config.json` |
| Linux | `~/.config/Claude/claude_desktop_config.json` |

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

If `mcp-guard` is not on the PATH that the app sees, use its full path
(`which mcp-guard`). Desktop apps on macOS often start with a shorter PATH than
your shell.

The server's tools appear with the same names. The only difference is that
denied calls come back as errors instead of running.

Source: https://modelcontextprotocol.io/docs/develop/connect-local-servers
(read 21 Dec 2026).
