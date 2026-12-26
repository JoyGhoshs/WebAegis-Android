export const PLUGIN_API_VERSION = 1;

export function defineTool(spec = {}) {
  if (!spec || typeof spec !== 'object') throw new Error('Tool specification must be an object.');
  return { ...spec };
}

export function definePlugin(spec = {}) {
  if (!spec || typeof spec !== 'object') throw new Error('Plugin specification must be an object.');
  return { apiVersion: PLUGIN_API_VERSION, ...spec };
}

export function isPluginToolResult(value) {
  return value === null || ['string', 'number', 'boolean', 'object'].includes(typeof value);
}

export const PLUGIN_SDK_NOTES = `Custom plugins are trusted in-process JavaScript modules.
- Export a plugin object with id, name, version and tools[].
- Each tool needs name, description, parameters (JSON Schema) and handler(args, ctx).
- Use ctx.httpRequest, ctx.runTool, ctx.browserSession and ctx.addFinding so scope, budgets, audits and proof gates remain enforced.
- Never return raw secrets/PII; use ctx.log/ctx.emit for audit events.
- Plugin tools are available to all working roles unless the plugin specifies roles: ['observer', ...].
- Reload plugins with POST /api/plugins/reload after changing files.`;
