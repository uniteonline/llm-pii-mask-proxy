import test from 'node:test';
import assert from 'node:assert/strict';
import http from 'node:http';
import { createMaskVault } from '../src/masker.mjs';
import { createMaskProxyServer } from '../src/proxy.mjs';

test('createMaskVault masks & restores secrets and Russian 152-FZ PII cleanly in memory', () => {
  const vault = createMaskVault({ mode: 'all' });
  const input =
    'DB=postgres://svc:TopSecret99@10.24.1.8:5432/app ' +
    'key=sk-1234567890abcdef123456 ' +
    'email=ivan.petrov@company.ru ' +
    'phone=+7 (999) 123-45-67 ' +
    'СНИЛС 123-456-789 01 ' +
    'ИНН 7707083893 ' +
    'repeat=ivan.petrov@company.ru';

  const masked = vault.maskText(input);
  assert.doesNotMatch(masked, /TopSecret99/);
  assert.doesNotMatch(masked, /sk-1234567890abcdef123456/);
  assert.doesNotMatch(masked, /ivan\.petrov@company\.ru/);
  assert.doesNotMatch(masked, /123-45-67/);
  assert.doesNotMatch(masked, /123-456-789 01/);
  assert.doesNotMatch(masked, /7707083893/);
  // Same email maps to identical placeholder
  assert.equal((masked.match(/<<MS_MASK_EMAIL_1>>/g) || []).length, 2);
  assert.equal(vault.unmaskText(masked), input);
});

test('createStreamUnmasker restores placeholders split across SSE chunks', () => {
  const vault = createMaskVault({ mode: 'all' });
  const masked = vault.maskText('Contact alice@example.com ASAP');
  assert.ok(masked.includes('<<MS_MASK_EMAIL_1>>'));

  const u = vault.createStreamUnmasker();
  const part1 = u.push('data: {"text":"Send to <<MS_MASK_');
  const part2 = u.push('EMAIL_1>> now"}\n\n');
  const tail = u.flush();
  assert.equal(part1 + part2 + tail, 'data: {"text":"Send to alice@example.com now"}\n\n');
});

test('proxy masks outgoing request and unmasks both JSON and SSE streaming responses end-to-end', async () => {
  let upstreamSaw = '';
  const upstreamServer = http.createServer(async (req, res) => {
    const chunks = [];
    for await (const c of req) chunks.push(c);
    upstreamSaw = Buffer.concat(chunks).toString('utf8');
    const body = JSON.parse(upstreamSaw);

    if (body.stream) {
      res.writeHead(200, { 'content-type': 'text/event-stream' });
      const msg = body.messages[0].content;
      // Deliberately split placeholder across two SSE writes
      const mid = Math.floor(msg.length / 2);
      res.write(`data: {"delta":"${msg.slice(0, mid)}"}\n\n`);
      res.write(`data: {"delta":"${msg.slice(mid)}"}\n\n`);
      res.end();
      return;
    }

    res.writeHead(200, { 'content-type': 'application/json' });
    res.end(JSON.stringify({ echo: body.messages[0].content }));
  });

  await new Promise(r => upstreamServer.listen(0, '127.0.0.1', r));
  const upPort = upstreamServer.address().port;

  const proxyServer = createMaskProxyServer({ upstreamBaseUrl: `http://127.0.0.1:${upPort}` });
  await new Promise(r => proxyServer.listen(0, '127.0.0.1', r));
  const proxyPort = proxyServer.address().port;

  try {
    // 1. JSON roundtrip
    const r1 = await fetch(`http://127.0.0.1:${proxyPort}/v1/chat/completions`, {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ model: 'deepseek-v4-1-flash', messages: [{ role: 'user', content: 'Email bob@acme.ru, ИНН 7707083893' }] }),
    });
    assert.equal(r1.status, 200);
    assert.equal(r1.headers.get('x-pii-masked-count'), '2');
    assert.doesNotMatch(upstreamSaw, /bob@acme\.ru/);
    assert.doesNotMatch(upstreamSaw, /7707083893/);
    const j1 = await r1.json();
    assert.equal(j1.echo, 'Email bob@acme.ru, ИНН 7707083893');

    // 2. SSE streaming roundtrip
    const r2 = await fetch(`http://127.0.0.1:${proxyPort}/v1/chat/completions`, {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ model: 'deepseek-v4-1-flash', stream: true, messages: [{ role: 'user', content: 'Secret sk-secret1234567890abcdef' }] }),
    });
    const sseText = await r2.text();
    assert.doesNotMatch(upstreamSaw, /sk-secret1234567890abcdef/);
    assert.match(sseText, /sk-secret1234567890abcdef/);
  } finally {
    proxyServer.close();
    upstreamServer.close();
  }
});
