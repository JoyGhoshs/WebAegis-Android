import test from 'node:test';
import assert from 'node:assert/strict';
import http from 'node:http';
import {
  chat, testProvider, openaiUrl, anthropicUrl, toOpenAITools, toAnthropicTools,
  toOpenAIMessages, toAnthropicMessages, extractJson, normalizeProvider, listProviderModels,
} from '../src/providers.js';

async function startServer(handler) {
  const requests = [];
  const srv = http.createServer(async (req, res) => {
    let raw = '';
    for await (const chunk of req) raw += chunk;
    let body = null;
    try { body = raw ? JSON.parse(raw) : {}; } catch { body = { _raw: raw }; }
    requests.push({ method: req.method, url: req.url, headers: req.headers, body });
    try { await handler(req, res, body, requests.length); } catch (e) {
      res.writeHead(500, { 'content-type': 'application/json' });
      res.end(JSON.stringify({ error: { message: String(e.message || e) } }));
    }
  });
  await new Promise((resolve) => srv.listen(0, '127.0.0.1', resolve));
  const port = srv.address().port;
  return { srv, requests, url: `http://127.0.0.1:${port}`, close: () => new Promise((r) => srv.close(r)) };
}
function sendJson(res, status, obj) {
  res.writeHead(status, { 'content-type': 'application/json' });
  res.end(JSON.stringify(obj));
}

const TOOLS = [{
  name: 'search_code', description: 'Search captured code',
  parameters: { type: 'object', properties: { query: { type: 'string' }, regex: { type: 'boolean' } }, required: ['query'] },
}];

test('URL builders handle base URLs with and without version paths', () => {
  assert.equal(openaiUrl('https://api.openai.com'), 'https://api.openai.com/v1/chat/completions');
  assert.equal(openaiUrl('https://api.openai.com/v1'), 'https://api.openai.com/v1/chat/completions');
  assert.equal(openaiUrl('https://openrouter.ai/api/v1/'), 'https://openrouter.ai/api/v1/chat/completions');
  assert.equal(openaiUrl('https://gateway.corp/custom/chat/completions'), 'https://gateway.corp/custom/chat/completions');
  assert.equal(anthropicUrl('https://api.anthropic.com'), 'https://api.anthropic.com/v1/messages');
  assert.equal(anthropicUrl('https://api.anthropic.com/v1'), 'https://api.anthropic.com/v1/messages');
  assert.equal(anthropicUrl('https://proxy.corp/v1/messages'), 'https://proxy.corp/v1/messages');
});

test('neutral schemas lower correctly to OpenAI and Anthropic wire formats', () => {
  const openaiTools = toOpenAITools(TOOLS);
  assert.equal(openaiTools[0].type, 'function');
  assert.equal(openaiTools[0].function.name, 'search_code');
  assert.deepEqual(openaiTools[0].function.parameters, TOOLS[0].parameters);
  const anthropicTools = toAnthropicTools(TOOLS);
  assert.equal(anthropicTools[0].name, 'search_code');
  assert.deepEqual(anthropicTools[0].input_schema, TOOLS[0].parameters);
  assert.equal(anthropicTools[0].type, undefined);

  const oMsg = toOpenAIMessages('sys', [
    { role: 'user', content: 'hello' },
    { role: 'assistant', content: 'calling', toolCalls: [{ id: 'call_1', name: 'search_code', arguments: { query: 'x' } }] },
    { role: 'tool', toolCallId: 'call_1', name: 'search_code', content: '{"matches":[]}' },
  ]);
  assert.equal(oMsg[0].role, 'system');
  assert.equal(oMsg[2].tool_calls[0].id, 'call_1');
  assert.equal(typeof oMsg[2].tool_calls[0].function.arguments, 'string');
  assert.equal(JSON.parse(oMsg[2].tool_calls[0].function.arguments).query, 'x');
  assert.equal(oMsg[3].role, 'tool');
  assert.equal(oMsg[3].tool_call_id, 'call_1');

  const aMsg = toAnthropicMessages([
    { role: 'user', content: 'hello' },
    { role: 'assistant', content: 'calling', toolCalls: [{ id: 'toolu_1', name: 'search_code', arguments: { query: 'x' } }] },
    { role: 'tool', toolCallId: 'toolu_1', name: 'search_code', content: '{"matches":[]}' },
    { role: 'tool', toolCallId: 'toolu_2', name: 'read_script', content: 'code here' },
  ]);
  assert.equal(aMsg[1].role, 'assistant');
  const toolUse = aMsg[1].content.find((b) => b.type === 'tool_use');
  assert.equal(toolUse.id, 'toolu_1');
  assert.deepEqual(toolUse.input, { query: 'x' });
  assert.equal(aMsg[2].role, 'user');
  assert.equal(aMsg[2].content.length, 2, 'consecutive tool results are merged into one user turn');
  assert.equal(aMsg[2].content[0].type, 'tool_result');
  assert.equal(aMsg[2].content[0].tool_use_id, 'toolu_1');
});

test('extractJson parses fenced and prose-wrapped JSON', () => {
  assert.deepEqual(extractJson('```json\n{"ok":true}\n```'), { ok: true });
  assert.deepEqual(extractJson('Here is the result: {"a":1,"b":[2,3]} — done'), { a: 1, b: [2, 3] });
  assert.equal(extractJson('not json at all'), null);
  assert.equal(extractJson(''), null);
});

test('normalizeProvider sanitizes headers and fills defaults', () => {
  const p = normalizeProvider({ wire: 'anthropic', headers: { 'X-Good': 'v', 'Bad\nHeader': 'x', 'Authorization': 'Bearer z' } });
  assert.equal(p.wire, 'anthropic');
  assert.equal(p.baseUrl, 'https://api.anthropic.com/v1');
  assert.equal(p.headers['X-Good'], 'v');
  assert.equal(p.headers['Bad\nHeader'], undefined);
  assert.ok(p.model.startsWith('claude'));
  const p2 = normalizeProvider({ headers: '{"X-A":"1"}' });
  assert.deepEqual(p2.headers, { 'X-A': '1' });
});

test('OpenAI-compatible wire: tool calls, tool results, custom headers and token accounting', async () => {
  const mock = await startServer((req, res, body, count) => {
    if (count === 1) {
      return sendJson(res, 200, {
        choices: [{ message: { role: 'assistant', content: null, tool_calls: [{ id: 'call_abc', type: 'function', function: { name: 'search_code', arguments: '{"query":"innerHTML"}' } }] }, finish_reason: 'tool_calls' }],
        usage: { prompt_tokens: 12, completion_tokens: 8, total_tokens: 20 },
      });
    }
    return sendJson(res, 200, {
      choices: [{ message: { role: 'assistant', content: 'All done.' }, finish_reason: 'stop' }],
      usage: { prompt_tokens: 30, completion_tokens: 4, total_tokens: 34 },
    });
  });
  try {
    const provider = { wire: 'openai', baseUrl: `${mock.url}/v1`, model: 'test-model', apiKey: 'sk-test-123', headers: { 'X-Custom': 'yes' }, temperature: 0.1, maxTokens: 512 };
    const r1 = await chat(provider, { system: 'You are a reviewer.', messages: [{ role: 'user', content: 'Review.' }], tools: TOOLS });
    assert.equal(r1.wire, 'openai');
    assert.equal(r1.toolCalls.length, 1);
    assert.equal(r1.toolCalls[0].id, 'call_abc');
    assert.equal(r1.toolCalls[0].name, 'search_code');
    assert.deepEqual(r1.toolCalls[0].arguments, { query: 'innerHTML' });
    assert.equal(r1.usage.totalTokens, 20);
    assert.equal(mock.requests[0].url, '/v1/chat/completions');
    assert.equal(mock.requests[0].headers.authorization, 'Bearer sk-test-123');
    assert.equal(mock.requests[0].headers['x-custom'], 'yes');
    assert.equal(mock.requests[0].body.tools[0].function.name, 'search_code');
    assert.equal(mock.requests[0].body.tool_choice, 'auto');
    assert.equal(mock.requests[0].body.messages[0].role, 'system');
    assert.equal(mock.requests[0].body.max_tokens, 512);

    const r2 = await chat(provider, {
      system: 'You are a reviewer.',
      messages: [
        { role: 'user', content: 'Review.' },
        { role: 'assistant', content: '', toolCalls: r1.toolCalls },
        { role: 'tool', toolCallId: 'call_abc', name: 'search_code', content: '{"matches":[]}' },
      ],
      tools: TOOLS,
    });
    assert.equal(r2.text, 'All done.');
    assert.equal(r2.toolCalls.length, 0);
    const msgs = mock.requests[1].body.messages;
    assert.equal(msgs[2].role, 'assistant');
    assert.equal(msgs[2].tool_calls[0].id, 'call_abc');
    assert.equal(msgs[3].role, 'tool');
    assert.equal(msgs[3].tool_call_id, 'call_abc');
  } finally { await mock.close(); }
});

test('OpenAI-compatible wire: falls back from json_schema to json_object and uses max_completion_tokens for reasoning models', async () => {
  const mock = await startServer((req, res, body, count) => {
    if (body.response_format && body.response_format.type === 'json_schema') {
      return sendJson(res, 400, { error: { message: 'Invalid parameter: response_format json_schema is not supported by this model' } });
    }
    assert.ok(!('max_tokens' in body), 'reasoning models should receive max_completion_tokens');
    assert.ok('max_completion_tokens' in body);
    return sendJson(res, 200, { choices: [{ message: { role: 'assistant', content: '{"summary":"ok"}' } }], usage: { prompt_tokens: 5, completion_tokens: 2, total_tokens: 7 } });
  });
  try {
    const provider = { wire: 'openai', baseUrl: mock.url, model: 'o3-mini', apiKey: 'k' };
    const r = await chat(provider, {
      system: 'sys', messages: [{ role: 'user', content: 'hi' }],
      jsonSchema: { type: 'object', properties: { summary: { type: 'string' } }, required: ['summary'] },
    });
    assert.equal(mock.requests.length, 2);
    assert.equal(mock.requests[0].body.response_format.type, 'json_schema');
    assert.equal(mock.requests[1].body.response_format.type, 'json_object');
    assert.deepEqual(extractJson(r.text), { summary: 'ok' });
  } finally { await mock.close(); }
});

test('Anthropic-compatible wire: tool_use parsing, tool_result round-trip, headers and structured-output fallback', async () => {
  const mock = await startServer((req, res, body, count) => {
    if (body.output_config) return sendJson(res, 400, { type: 'error', error: { type: 'invalid_request_error', message: 'output_config.format is not supported' } });
    if (count === 1) {
      return sendJson(res, 200, {
        content: [{ type: 'text', text: 'Let me look.' }, { type: 'tool_use', id: 'toolu_1', name: 'search_code', input: { query: 'eval' } }],
        stop_reason: 'tool_use', usage: { input_tokens: 20, output_tokens: 7 },
      });
    }
    return sendJson(res, 200, { content: [{ type: 'text', text: 'Final answer.' }], stop_reason: 'end_turn', usage: { input_tokens: 40, output_tokens: 3 } });
  });
  try {
    const provider = { wire: 'anthropic', baseUrl: mock.url, model: 'claude-test', apiKey: 'sk-ant-test', headers: { 'X-Extra': '1' } };
    const r1 = await chat(provider, { system: 'Review carefully.', messages: [{ role: 'user', content: 'Review.' }], tools: TOOLS });
    assert.equal(r1.wire, 'anthropic');
    assert.equal(r1.text, 'Let me look.');
    assert.equal(r1.toolCalls.length, 1);
    assert.deepEqual(r1.toolCalls[0], { id: 'toolu_1', name: 'search_code', arguments: { query: 'eval' } });
    assert.equal(r1.usage.inputTokens, 20);
    assert.equal(r1.usage.outputTokens, 7);
    assert.equal(mock.requests[0].url, '/v1/messages');
    assert.equal(mock.requests[0].headers['x-api-key'], 'sk-ant-test');
    assert.equal(mock.requests[0].headers['anthropic-version'], '2023-06-01');
    assert.equal(mock.requests[0].headers['x-extra'], '1');
    assert.equal(mock.requests[0].body.system, 'Review carefully.');
    assert.equal(mock.requests[0].body.tools[0].input_schema.type, 'object');
    assert.equal(mock.requests[0].body.tool_choice.type, 'auto');

    const r2 = await chat(provider, {
      system: 'Review carefully.',
      messages: [
        { role: 'user', content: 'Review.' },
        { role: 'assistant', content: 'Let me look.', toolCalls: r1.toolCalls },
        { role: 'tool', toolCallId: 'toolu_1', name: 'search_code', content: 'match at line 3' },
      ],
      tools: TOOLS,
    });
    assert.equal(r2.text, 'Final answer.');
    const msgs = mock.requests[1].body.messages;
    assert.equal(msgs[2].content.some((b) => b.type === 'tool_result' && b.tool_use_id === 'toolu_1'), true);
    assert.equal(msgs[2].content.find((b) => b.type === 'tool_result').content, 'match at line 3');

    // Structured output: first attempt rejected for output_config, second succeeds.
    const before = mock.requests.length;
    const r3 = await chat({ ...provider, temperature: undefined }, {
      system: 'sys', messages: [{ role: 'user', content: 'json please' }],
      jsonSchema: { type: 'object', properties: { ok: { type: 'boolean' } }, required: ['ok'] },
    });
    assert.equal(mock.requests.length - before, 2);
    assert.equal(mock.requests[before].body.output_config.format.type, 'json_schema');
    assert.equal(mock.requests[before + 1].body.output_config, undefined);
    assert.equal(r3.text, 'Final answer.');
  } finally { await mock.close(); }
});

test('testProvider reports success and failure cleanly', async () => {
  const mock = await startServer((req, res) => sendJson(res, 200, {
    choices: [{ message: { role: 'assistant', content: '{"ok":true,"echo":"webaegis"}' } }],
    usage: { prompt_tokens: 3, completion_tokens: 5, total_tokens: 8 },
  }));
  try {
    const ok = await testProvider({ wire: 'openai', baseUrl: mock.url, model: 'm', apiKey: 'k' });
    assert.equal(ok.ok, true);
    assert.equal(ok.wire, 'openai');
    assert.ok(ok.endpoint.endsWith('/chat/completions'));
    assert.equal(typeof ok.latencyMs, 'number');
    assert.ok(ok.sample.includes('webaegis'));
  } finally { await mock.close(); }

  const bad = await testProvider({ wire: 'openai', baseUrl: 'http://127.0.0.1:1/v1', model: 'm', apiKey: 'k', timeoutMs: 5000 });
  assert.equal(bad.ok, false);
  assert.match(bad.error, /Provider request failed|timed out|fetch failed|ECONNREFUSED/i);
});

test('provider loopback fallback resolves localhost and connection errors include cause + tried endpoints', async () => {
  const mock = await startServer((req, res) => sendJson(res, 200, {
    choices: [{ message: { role: 'assistant', content: '{"ok":true}' } }],
    usage: { prompt_tokens: 3, completion_tokens: 5, total_tokens: 8 },
  }));
  try {
    const localhostBase = mock.url.replace('127.0.0.1', 'localhost');
    const ok = await testProvider({ wire: 'openai', baseUrl: localhostBase, model: 'm', apiKey: '' });
    assert.equal(ok.ok, true, `localhost provider should connect: ${ok.error || ''}`);
    assert.ok(ok.endpoint.endsWith('/chat/completions'));
  } finally { await mock.close(); }

  const bad = await testProvider({ wire: 'openai', baseUrl: 'http://127.0.0.1:1/v1', model: 'm', apiKey: '', timeoutMs: 3000 });
  assert.equal(bad.ok, false);
  assert.match(bad.error, /Provider unreachable/);
  assert.match(bad.error, /ECONNREFUSED|fetch failed|ETIMEDOUT/);
  assert.match(bad.error, /Tried:/);
  assert.ok(Array.isArray(bad.tried) && bad.tried.length >= 1);
});

test('listProviderModels retrieves model IDs and surfaces auth errors', async () => {
  const mock = await startServer((req, res) => {
    if (req.url === '/v1/models') return sendJson(res, 200, { object: 'list', data: [{ id: 'alpha' }, { id: 'beta' }, { id: 'alpha' }] });
    return sendJson(res, 404, { error: { message: 'not found' } });
  });
  try {
    const r = await listProviderModels({ wire: 'openai', baseUrl: `${mock.url}/v1`, apiKey: 'k' });
    assert.equal(r.ok, true);
    assert.deepEqual(r.models, ['alpha', 'beta']);
    assert.equal(mock.requests[0].headers.authorization, 'Bearer k');
    assert.ok(r.endpoint.endsWith('/v1/models'));
  } finally { await mock.close(); }

  const auth = await startServer((req, res) => sendJson(res, 401, { error: { message: 'an API key is required' } }));
  try {
    const r = await listProviderModels({ wire: 'openai', baseUrl: `${auth.url}/v1` });
    assert.equal(r.ok, false);
    assert.match(r.error, /401/);
    assert.match(r.error, /API key/i);
  } finally { await auth.close(); }
});

test('provider HTTP errors surface status and message without leaking the API key', async () => {
  const mock = await startServer((req, res) => sendJson(res, 401, { error: { message: 'Incorrect API key provided' } }));
  try {
    await assert.rejects(
      () => chat({ wire: 'openai', baseUrl: mock.url, model: 'm', apiKey: 'sk-super-secret-key-123' }, { messages: [{ role: 'user', content: 'hi' }] }),
      (e) => {
        assert.equal(e.status, 401);
        assert.match(e.message, /401/);
        assert.match(e.message, /Incorrect API key/);
        assert.ok(!e.message.includes('sk-super-secret-key-123'), 'error must not echo the API key');
        return true;
      },
    );
  } finally { await mock.close(); }
});
