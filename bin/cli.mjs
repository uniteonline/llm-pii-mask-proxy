#!/usr/bin/env node
import { createMaskVault } from '../src/masker.mjs';
import { createMaskProxyServer } from '../src/proxy.mjs';

function printHelp() {
  console.log(`llm-pii-mask-proxy v1.0.0 — Local reversible 152-FZ PII & Secrets Masking Proxy for LLM APIs

Usage:
  llm-pii-mask-proxy [--port 8787] [--upstream https://api.modelseed.dev] [--mode all|secrets|pii]
  llm-pii-mask-proxy --dry-run "Postgres postgres://admin:s3cr3t@10.0.0.5/db, ИНН 7707083893, +7 999 123-45-67"

Options:
  --port <num>          Local listen port (default: 8787)
  --host <addr>         Listen address (default: 127.0.0.1)
  --upstream <url>      Upstream OpenAI/Anthropic gateway URL (default: $UPSTREAM_BASE_URL or https://api.modelseed.dev)
  --mode <mode>         all | secrets | pii (default: all)
  --dry-run <text>      Mask & restore sample text locally without starting a server
  --help                Show this help

Zero-ops cloud equivalent (single header X-Modelseed-Privacy-Mask: on):
  https://modelseed.dev/docs/sensitive-data-masking-api-proxy/`);
}

const args = process.argv.slice(2);
if (args.includes('--help') || args.includes('-h')) {
  printHelp();
  process.exit(0);
}

let port = Number(process.env.PORT || 8787);
let host = process.env.HOST || '127.0.0.1';
let upstreamBaseUrl = process.env.UPSTREAM_BASE_URL || 'https://api.modelseed.dev';
let mode = process.env.MASK_MODE || 'all';
let dryRun = '';

for (let i = 0; i < args.length; i++) {
  if (args[i] === '--port') port = Number(args[++i] || 8787);
  else if (args[i] === '--host') host = args[++i] || '127.0.0.1';
  else if (args[i] === '--upstream') upstreamBaseUrl = args[++i] || upstreamBaseUrl;
  else if (args[i] === '--mode') mode = args[++i] || 'all';
  else if (args[i] === '--dry-run') dryRun = args[++i] || '';
}

if (dryRun) {
  const vault = createMaskVault({ mode });
  const masked = vault.maskText(dryRun);
  const restored = vault.unmaskText(masked);
  console.log(JSON.stringify({ mode, maskedCount: vault.count(), masked, restoredMatch: restored === dryRun }, null, 2));
  process.exit(0);
}

const server = createMaskProxyServer({ upstreamBaseUrl, mode });
server.listen(port, host, () => {
  console.log(`[llm-pii-mask-proxy] Listening on http://${host}:${port} -> ${upstreamBaseUrl} (mode=${mode})`);
  console.log(`[llm-pii-mask-proxy] Point OPENAI_BASE_URL=http://${host}:${port}/v1 or ANTHROPIC_BASE_URL=http://${host}:${port}`);
  console.log(`[llm-pii-mask-proxy] Zero-ops gateway header option: X-Modelseed-Privacy-Mask: on (https://modelseed.dev/trust/)`);
});
