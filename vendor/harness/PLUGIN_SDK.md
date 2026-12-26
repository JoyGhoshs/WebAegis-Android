# WebAegis Custom Tool Plugin SDK

Custom plugins add agent tools without modifying core code. They are trusted JavaScript modules loaded in-process into the harness. Only install plugins you trust.

## Plugin layout

```
plugins/
  my-plugin/
    index.js
```

A plugin can also be a `.js`/`.mjs` file directly under `plugins/`. Change the search path with `WEBAEGIS_PLUGIN_DIRS=/path/a:/path/b`.

Example module:

```js
import { definePlugin, defineTool } from '../../src/plugin-sdk.js';

export default definePlugin({
  id: 'my-plugin',
  name: 'My Plugin',
  version: '1.0.0',
  description: 'Short plugin description.',
  roles: ['observer', 'assessor', 'validator', 'exploiter'], // optional; default all working roles
  tools: [
    defineTool({
      name: 'custom_example',
      description: 'What the tool does and when the agent should use it.',
      parameters: { type: 'object', properties: { input: { type: 'string' } }, required: ['input'] },
      handler: async (args, ctx) => {
        // Use ctx helpers so scope, budgets, audit and proof gates remain enforced.
        const res = await ctx.httpRequest({ method: 'GET', url: '/api/example', reason: 'plugin probe' });
        return { status: res.status, preview: String(res.bodyPreview || '').slice(0, 200) };
      },
    }),
  ],
});
```

## Rules

- Plugin id: lowercase letters, numbers, `_` or `-` (2-49 chars).
- Tool name: lowercase letters, numbers, `_` (3-50 chars); cannot collide with built-in tools or another plugin.
- `parameters` must be a JSON Schema object; `handler(args, ctx)` must be async/sync.
- Default timeout is 30s (host can set `timeoutMs` up to 120s).
- Plugin tools are added to `TOOL_SCHEMAS` and `ALLOWED_TOOLS`; the agent sees them via `tool_list`/model schemas.
- Reload after editing with `POST /api/plugins/reload` or restart the harness.

## Handler context (`ctx`)

- `scan` — current assessment state (avoid returning secrets/PII).
- `agentRole`, `args` — calling role and tool arguments.
- `httpRequest(req)` — scope-pinned, session-authenticated request client (budgeted).
- `runTool({tool,target,options,reason})` — Kali tool runner when configured.
- `browserSession` — agent browser session (when deep browser enabled).
- `addFinding(finding)` — submit through the normal finding layer; proof rules still apply.
- `locateFinding(key)` — find a finding/candidate.
- `log(level,msg)` and `emit(type,payload)` — audit log and SSE event hooks.

## Security expectations

- Plugins are trusted code; do not load third-party plugins blindly.
- Use `ctx.httpRequest`/`ctx.runTool` so scope pinning, budgets, request governor and audit apply.
- Do not read or return raw secrets, tokens or PII; mask sensitive values.
- Do not perform destructive actions or bypass the proof gate.
- Plugin output is untrusted data and is wrapped by the tool layer.

## API

- `GET /api/plugins` — loaded plugins, tools, dirs and load errors.
- `POST /api/plugins/reload` — reload plugin modules from disk.
