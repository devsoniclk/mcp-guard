# VS Code

VS Code's MCP configuration uses a `servers` object, and a stdio entry needs an
explicit `"type": "stdio"`.

```json
{
  "servers": {
    "guarded-fs": {
      "type": "stdio",
      "command": "mcp-guard",
      "args": ["--policy", "/abs/path/policy.json", "--",
               "npx", "-y", "@modelcontextprotocol/server-filesystem", "/home/me/work"]
    }
  }
}
```

Put it in the workspace `mcp.json`, which the add-server flow offers as the
workspace-root `.mcp.json` when you want to share it through source control.

You can also skip the file: Command Palette, `MCP: Add Server`, choose
`Command (stdio)`, and enter the launch command above.

VS Code can sandbox a server itself (`sandboxEnabled`). Running both is fine:
mcp-guard decides which calls are allowed, VS Code decides what the process can
reach.

Source: https://code.visualstudio.com/docs/copilot/reference/mcp-configuration
(read 21 Dec 2026).
