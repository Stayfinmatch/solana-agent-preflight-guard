import { createSolanaPreflightPlugin } from './solana-agent-kit.mjs';

/**
 * Export Model Context Protocol (MCP) tool definitions & dispatcher for Claude, Cursor, and Solana Developer MCP hosts.
 */
export function getPreflightMcpTools(config = {}) {
  const plugin = createSolanaPreflightPlugin(config);
  const tools = plugin.actions.map((action) => ({
    name: action.name.toLowerCase(),
    description: action.description,
    inputSchema: action.schema
  }));

  const handlers = new Map(
    plugin.actions.map((action) => [action.name.toLowerCase(), action.handler])
  );

  return {
    tools,
    async callTool(name, args = {}) {
      const fn = handlers.get(String(name).toLowerCase());
      if (!fn) {
        throw new Error(`Unknown preflight MCP tool: ${name}`);
      }
      const result = await fn(args);
      return {
        content: [{ type: 'text', text: JSON.stringify(result, null, 2) }],
        structuredContent: result
      };
    }
  };
}
