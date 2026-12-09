import http from 'node:http';
import { createMaskVault } from './masker.mjs';

export function createMaskProxyServer({
  upstreamBaseUrl = 'https://api.modelseed.dev',
  mode = 'all',
  fetchImpl = fetch,
} = {}) {
  const upstream = upstreamBaseUrl.replace(/\/+$/, '');

  return http.createServer(async (req, res) => {
    try {
      if (req.url === '/healthz') {
        res.writeHead(200, { 'content-type': 'application/json' });
        res.end(JSON.stringify({ ok: true, upstream, mode }));
        return;
      }

      const chunks = [];
      for await (const c of req) chunks.push(c);
      const rawBody = Buffer.concat(chunks).toString('utf8');

      const vault = createMaskVault({ mode });
      let forwardBody = rawBody;
      const contentType = String(req.headers['content-type'] || '');

      if (req.method === 'POST' && rawBody && contentType.includes('application/json')) {
        try {
          const parsed = JSON.parse(rawBody);
          forwardBody = JSON.stringify(vault.maskObject(parsed));
        } catch {
          forwardBody = vault.maskText(rawBody);
        }
      }

      const forwardHeaders = {};
      for (const [k, v] of Object.entries(req.headers)) {
        const lk = k.toLowerCase();
        if (['host', 'content-length', 'connection', 'accept-encoding'].includes(lk)) continue;
        if (v !== undefined) forwardHeaders[k] = v;
      }

      const targetUrl = `${upstream}${req.url}`;
      const upRes = await fetchImpl(targetUrl, {
        method: req.method,
        headers: forwardHeaders,
        body: req.method === 'GET' || req.method === 'HEAD' ? undefined : forwardBody,
      });

      const outHeaders = { 'x-pii-masked-count': String(vault.count()) };
      for (const [k, v] of upRes.headers.entries()) {
        const lk = k.toLowerCase();
        if (['content-length', 'content-encoding', 'transfer-encoding', 'connection'].includes(lk)) continue;
        outHeaders[k] = v;
      }

      const upCt = String(upRes.headers.get('content-type') || '');
      res.writeHead(upRes.status, outHeaders);

      if (upCt.includes('text/event-stream') && upRes.body) {
        const decoder = new TextDecoder();
        const textUnmasker = vault.createStreamUnmasker();
        const rawUnmasker = vault.createStreamUnmasker();
        let lineBuf = '';

        function processSseLine(line) {
          if (!line.startsWith('data:')) return rawUnmasker.push(line);
          const payload = line.slice(5).trim();
          if (!payload || payload === '[DONE]') return line;
          try {
            const ev = JSON.parse(payload);
            // OpenAI Chat Completions: choices[].delta.content
            if (Array.isArray(ev.choices)) {
              let touched = false;
              for (const ch of ev.choices) {
                if (typeof ch?.delta?.content === 'string') {
                  ch.delta.content = textUnmasker.push(ch.delta.content);
                  touched = true;
                }
              }
              if (touched) return `data: ${JSON.stringify(ev)}`;
            }
            // Anthropic Messages: delta.text
            if (typeof ev?.delta?.text === 'string') {
              ev.delta.text = textUnmasker.push(ev.delta.text);
              return `data: ${JSON.stringify(ev)}`;
            }
            // OpenAI Responses / simple delta string
            if (typeof ev?.delta === 'string') {
              ev.delta = textUnmasker.push(ev.delta);
              return `data: ${JSON.stringify(ev)}`;
            }
            return `data: ${vault.unmaskJsonString(payload)}`;
          } catch {
            return rawUnmasker.push(line);
          }
        }

        const reader = upRes.body.getReader();
        while (true) {
          const { value, done } = await reader.read();
          if (done) break;
          lineBuf += decoder.decode(value, { stream: true });
          const lines = lineBuf.split('\n');
          lineBuf = lines.pop() ?? '';
          for (const line of lines) {
            res.write(processSseLine(line) + '\n');
          }
        }
        lineBuf += decoder.decode();
        if (lineBuf) res.write(processSseLine(lineBuf));
        const rem = textUnmasker.flush();
        if (rem) res.write(`data: ${JSON.stringify({ delta: rem })}\n\n`);
        const rawRem = rawUnmasker.flush();
        if (rawRem) res.write(rawRem);
        res.end();
        return;
      }

      const upText = await upRes.text();
      const restored = upCt.includes('application/json') ? vault.unmaskJsonString(upText) : vault.unmaskText(upText);
      res.end(restored);
    } catch (err) {
      res.writeHead(502, { 'content-type': 'application/json' });
      res.end(JSON.stringify({ error: { message: `llm-pii-mask-proxy error: ${err instanceof Error ? err.message : String(err)}` } }));
    }
  });
}
