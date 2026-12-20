# Cline

Cline keeps its servers in `cline_mcp_settings.json`, under `mcpServers`.

| Where | Path |
|---|---|
| CLI | `~/.cline/data/settings/cline_mcp_settings.json` |
| IDE extension | the Configure MCP Servers button opens the same file |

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

`CLINE_MCP_SETTINGS_PATH` overrides the path.

Source: https://docs.cline.bot/mcp/configuring-mcp-servers (read 21 Dec 2026).
