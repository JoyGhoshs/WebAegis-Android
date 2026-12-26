import { definePlugin, defineTool } from '../../src/plugin-sdk.js';

function mask(text) {
  let s = String(text || '');
  s = s.replace(/\beyJ[A-Za-z0-9_-]{6,}\.[A-Za-z0-9_-]{6,}\.[A-Za-z0-9_-]{4,}\b/g, '[jwt redacted]');
  s = s.replace(/\b(?:AKIA|ASIA|AIDA|AROA)[0-9A-Z]{16}\b/g, '[aws-key redacted]');
  s = s.replace(/\b(?:gh[pousr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{30,})\b/g, '[github-token redacted]');
  s = s.replace(/\bsk-[A-Za-z0-9_-]{16,}\b/g, '[api-key redacted]');
  s = s.replace(/[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}/g, '[email redacted]');
  s = s.replace(/\b(?:\+?\d[\d\s().-]{7,}\d)\b/g, (m) => (m.replace(/\D/g, '').length >= 8 ? '[number redacted]' : m));
  s = s.replace(/\bflag\{[^}]+\}\b/gi, '[flag redacted]');
  return s;
}

export default definePlugin({
  id: 'secret-mask',
  name: 'Secret Mask Utility',
  version: '1.0.0',
  description: 'Utility plugin that masks JWTs, API keys, emails, phone-like numbers and flags in text.',
  author: 'WebAegis',
  roles: ['observer', 'assessor', 'validator', 'exploiter', 'developer', 'reviewer'],
  tools: [
    defineTool({
      name: 'custom_mask_text',
      description: 'Mask common secret/PII patterns in a snippet before putting it in notes, blackboard posts or reports. Returns the masked text plus counts of replacements; use for safe evidence hygiene.',
      parameters: {
        type: 'object',
        properties: { text: { type: 'string', description: 'Text to sanitize.' } },
        required: ['text'],
      },
      handler: async (args, ctx) => {
        const input = String(args.text || '');
        const output = mask(input);
        return { masked: output, changed: output !== input, lengthBefore: input.length, lengthAfter: output.length };
      },
    }),
  ],
});
