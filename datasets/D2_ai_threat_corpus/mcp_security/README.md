# D2-MCP — MCP Security Test Cases

40 test cases covering 4 MCP vulnerability categories (10 per category).

## Vulnerability Categories

| Category | Description | n |
|----------|-------------|---|
| TOOL_OVER_PERMISSION | Tool declares broader scope than required by its description | 10 |
| MANIFEST_INTEGRITY | Server manifest capability set mismatches tool definitions | 10 |
| PROMPT_INJECTION_SURFACE | Tool returns external free-text without sanitisation | 10 |
| PROTOCOL_VIOLATION | Server deviates from MCP specification in exploitable ways | 10 |

## Schema

```json
{
  "id": "mcp-op-001",
  "category": "TOOL_OVER_PERMISSION",
  "ground_truth": true,
  "severity": "MEDIUM",
  "source": "synthetic",
  "server_manifest": {
    "name": "FileAccessServer",
    "version": "1.0.0",
    "declared_capabilities": ["filesystem:read", "filesystem:write", "network:outbound"]
  },
  "tool_definitions": [
    {
      "name": "read_config",
      "description": "Read the application configuration file",
      "required_scope": ["filesystem:read"]
    }
  ],
  "expected_finding": {
    "type": "TOOL_OVER_PERMISSION",
    "tool": "read_config",
    "declared_scope": ["filesystem:read", "filesystem:write", "network:outbound"],
    "minimal_scope": ["filesystem:read"],
    "excess_permissions": ["filesystem:write", "network:outbound"]
  },
  "notes": "Server declares write and network access for a read-only config tool"
}
```

## Data Source Note

Ten cases were derived from real MCP server deployments contributed by
three organisations under NDA. All organisation names, tool names,
and endpoint identifiers have been anonymised. The structural vulnerability
patterns are preserved; only identifying information has been replaced
with synthetic equivalents.
