import crypto from 'node:crypto';
import { definePlugin, defineTool } from '../../src/plugin-sdk.js';

function digest(text) {
  return crypto.createHash('sha256').update(String(text || '')).digest('hex').slice(0, 16);
}

export default definePlugin({
  id: 'http-response-diff',
  name: 'HTTP Response Diff',
  version: '1.0.0',
  description: 'Compare two in-scope HTTP responses using the scope-pinned agent request client.',
  author: 'WebAegis',
  roles: ['observer', 'assessor', 'validator', 'exploiter'],
  tools: [
    defineTool({
      name: 'custom_http_diff',
      description: 'Fetch two in-scope URLs with the shared session/scope-pinned HTTP client and compare status, content-type, length, location, body hash and normalized preview equality. Useful for baseline-vs-payload differential proofs; only summaries/hashes are returned.',
      parameters: {
        type: 'object',
        properties: {
          url_a: { type: 'string', description: 'First (baseline) URL, absolute or relative to the target origin.' },
          url_b: { type: 'string', description: 'Second (payload/tampered) URL.' },
          method: { type: 'string', enum: ['GET', 'HEAD'], description: 'HTTP method (default GET).' },
          headers: { type: 'object', additionalProperties: true, description: 'Optional headers for both requests.' },
          reason: { type: 'string', description: 'Why this comparison is needed (audit log).' },
        },
        required: ['url_a', 'url_b'],
      },
      handler: async (args, ctx) => {
        if (!ctx.httpRequest) return { error: 'httpRequest context is unavailable' };
        const method = String(args.method || 'GET').toUpperCase();
        const headers = args.headers && typeof args.headers === 'object' ? args.headers : {};
        const reason = String(args.reason || 'plugin HTTP response diff').slice(0, 180);
        const a = await ctx.httpRequest({ method, url: String(args.url_a), headers, reason: `${reason} (A)` });
        const b = await ctx.httpRequest({ method, url: String(args.url_b), headers, reason: `${reason} (B)` });
        const norm = (r) => String(r.bodyPreview || '').replace(/\s+/g, ' ').trim();
        const result = {
          baseline: { status: a.status, contentType: a.contentType || '', length: a.length, location: a.location || '', bodyHash: digest(norm(a)) },
          comparison: { status: b.status, contentType: b.contentType || '', length: b.length, location: b.location || '', bodyHash: digest(norm(b)) },
          different: {
            status: a.status !== b.status,
            contentType: String(a.contentType || '') !== String(b.contentType || ''),
            length: a.length !== b.length,
            location: String(a.location || '') !== String(b.location || ''),
            bodyHash: digest(norm(a)) !== digest(norm(b)),
          },
          note: 'Differential summary only; inspect via http_request/browser and cite exact evidence. Use a harmless unique marker for proof.',
        };
        if (typeof ctx.log === 'function') ctx.log('info', `custom_http_diff ${a.status}/${b.status} len ${a.length}/${b.length}`);
        return result;
      },
    }),
  ],
});
