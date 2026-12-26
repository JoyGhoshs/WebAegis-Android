import { definePlugin, defineTool } from '../../src/plugin-sdk.js';

function shape(value, prefix, out, depth) {
  if (out.length >= 80 || depth > 3) return;
  if (Array.isArray(value)) {
    if (value.length) shape(value[0], `${prefix}[]`, out, depth + 1);
    else out.push(`${prefix}[]:array`);
    return;
  }
  if (value && typeof value === 'object') {
    for (const [k, v] of Object.entries(value).slice(0, 30)) {
      const pathName = prefix ? `${prefix}.${k}` : k;
      if (v && typeof v === 'object') shape(v, pathName, out, depth + 1);
      else out.push(`${pathName}:${Array.isArray(v) ? 'array' : typeof v}`);
      if (out.length >= 80) break;
    }
    return;
  }
  out.push(`${prefix}:${typeof value}`);
}

export default definePlugin({
  id: 'json-shape',
  name: 'JSON Response Shape',
  version: '1.0.0',
  description: 'Summarize JSON response field paths and types without returning raw values.',
  author: 'WebAegis',
  roles: ['observer', 'assessor', 'validator', 'exploiter'],
  tools: [
    defineTool({
      name: 'custom_json_shape',
      description: 'Request an in-scope JSON endpoint with the shared session/scope-pinned HTTP client and list response field paths with types (values are not returned). Useful for API/data-exposure mapping and payload field selection.',
      parameters: {
        type: 'object',
        properties: {
          url: { type: 'string', description: 'In-scope URL.' },
          method: { type: 'string', enum: ['GET', 'POST', 'PUT', 'PATCH', 'DELETE'], description: 'HTTP method (default GET).' },
          headers: { type: 'object', additionalProperties: true },
          body: { description: 'Optional request body.' },
          content_type: { type: 'string' },
          reason: { type: 'string' },
        },
        required: ['url'],
      },
      handler: async (args, ctx) => {
        if (!ctx.httpRequest) return { error: 'httpRequest context is unavailable' };
        const method = String(args.method || 'GET').toUpperCase();
        const res = await ctx.httpRequest({ method, url: String(args.url), headers: args.headers || {}, body: args.body, contentType: args.content_type || '', reason: String(args.reason || 'plugin JSON shape inspection').slice(0, 180) });
        let json = null;
        try { json = JSON.parse(String(res.bodyPreview || '')); } catch { json = null; }
        if (json === null) {
          return { status: res.status, contentType: res.contentType || '', length: res.length, json: false, note: 'Response body preview is not valid JSON; inspect with http_request.' };
        }
        const fields = [];
        if (Array.isArray(json)) {
          fields.push('(root):array');
          if (json.length) shape(json[0], '[]', fields, 0);
        } else {
          shape(json, '', fields, 0);
        }
        return { status: res.status, contentType: res.contentType || '', length: res.length, json: true, topLevel: Array.isArray(json) ? 'array' : 'object', fields: fields.slice(0, 80), note: 'Field paths/types only; values omitted.' };
      },
    }),
  ],
});
