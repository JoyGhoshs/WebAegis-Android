import { definePlugin, defineTool } from '../../src/plugin-sdk.js';

export default definePlugin({
  id: 'example-jwt-inspect',
  name: 'Example JWT Inspect',
  version: '1.0.0',
  description: 'Example custom tool plugin SDK module: decodes JWT header/payload without verifying signatures.',
  author: 'WebAegis',
  roles: ['observer', 'assessor', 'validator', 'exploiter', 'developer'],
  tools: [
    defineTool({
      name: 'custom_jwt_inspect',
      description: 'Decode a JWT header and payload claims without verifying the signature. Useful for authorized session/token analysis; claims may contain sensitive data, so mask values before reporting.',
      parameters: {
        type: 'object',
        properties: {
          token: { type: 'string', description: 'Compact JWT string (header.payload.signature).' },
        },
        required: ['token'],
      },
      handler: async (args, ctx) => {
        const token = String(args && args.token || '').trim();
        if (!token) return { error: 'token is required' };
        const parts = token.split('.');
        if (parts.length < 2) return { error: 'Not a compact JWT (expected at least header.payload).' };
        const decode = (part) => {
          try {
            const padded = part.replace(/-/g, '+').replace(/_/g, '/') + '='.repeat((4 - part.length % 4) % 4);
            return JSON.parse(Buffer.from(padded, 'base64').toString('utf8'));
          } catch { return null; }
        };
        const header = decode(parts[0]);
        const payload = decode(parts[1]);
        if (ctx && typeof ctx.log === 'function') ctx.log('info', 'custom_jwt_inspect decoded a JWT (signature not verified)');
        return { header, payload, signatureVerified: false, note: 'Signature was NOT verified; treat claims as untrusted and mask sensitive values before reporting.' };
      },
    }),
  ],
});
