# Codex CLI

Add the server with the CLI, or edit `~/.codex/config.toml` directly. A project
can carry its own `.codex/config.toml` in a trusted project.

```bash
codex mcp add guarded-fs -- \
  mcp-guard --policy "$PWD/policy.json" -- \
  npx -y @modelcontextprotocol/server-filesystem ~/work
```

The same configuration lives under `mcp_servers` in `config.toml`, which the
ChatGPT desktop app and the IDE extension also read, so one setup covers all
three.

Source: https://developers.openai.com/codex/mcp (read 21 Dec 2026).
