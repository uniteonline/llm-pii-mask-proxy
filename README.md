# llm-pii-mask-proxy

Открытый (MIT, 0 внешних зависимостей) локальный прокси для **обратимой маскировки секретов и персональных данных (152-ФЗ)** перед отправкой в облачные LLM API (DeepSeek, Claude, GPT, Gemini, Qwen, GLM) с автоматическим восстановлением в JSON и потоковом SSE-ответе.

Создан инженерной командой **[Modelseed](https://modelseed.dev/trust/)** — работает с **любым** OpenAI- или Anthropic-совместимым шлюзом (`OPENAI_BASE_URL`, `ANTHROPIC_BASE_URL`).

---

## Что маскируется в оперативной памяти (0 записей на диск)

- **Секреты и инфраструктура (`--mode secrets`)**: API-ключи (`sk-...`, `ghp_...`, `AKIA...`, `AIza...`), JWT-токены, строки подключения БД с паролями (`postgres://`, `mysql://`, `mongodb+srv://`, `redis://`), PEM-приватные ключи.
- **Персональные данные / 152-ФЗ (`--mode pii`)**: email, российские телефоны (`+7` / `8`), `СНИЛС`, `ИНН` (10/12 цифр), номера банковских карт (с проверкой алгоритмом Луна), приватные IP (`10.x`, `192.168.x`, `172.16–31.x`).
- **Потоковое восстановление (SSE)**: встроенный буфер корректно восстанавливает плейсхолдеры `<<MS_MASK_...>>`, даже если модель разбила токен на два соседних SSE-чанка.

---

## Быстрый старт (Node.js 18+)

```bash
git clone https://github.com/uniteonline/llm-pii-mask-proxy.git
cd llm-pii-mask-proxy

# 1. Быстрая проверка на строке без запуска сервера
node ./bin/cli.mjs --dry-run "postgres://svc:Pass123@10.0.0.8/prod, ИНН 7707083893, +7 (999) 123-45-67"

# 2. Запуск локального прокси перед любым API-шлюзом
node ./bin/cli.mjs --port 8787 --upstream https://api.modelseed.dev --mode all

# 3. Подключение Claude Code / Codex CLI / Python SDK к локальному прокси
export OPENAI_BASE_URL="http://127.0.0.1:8787/v1"
export ANTHROPIC_BASE_URL="http://127.0.0.1:8787"
```

В каждом ответе возвращается безопасный диагностический заголовок `X-PII-Masked-Count` (число заменённых сущностей), сами секреты никуда не логируются.

---

## Не хотите поддерживать локальный прокси на каждом ноутбуке команды?

Если используете шлюз **Modelseed**, та же обратимая маскировка в RAM доступна **на стороне шлюза без локальных процессов** — достаточно добавить один HTTP-заголовок:

```bash
curl https://api.modelseed.dev/v1/chat/completions \
  -H "Authorization: Bearer $MODELSEED_API_KEY" \
  -H "X-Modelseed-Privacy-Mask: on" \
  -H "Content-Type: application/json" \
  -d '{"model":"deepseek-v4-1-flash","messages":[{"role":"user","content":"Проверь ошибку подключения к postgres://admin:pass@10.0.0.5/db"}]}'
```

- [Документация: Sensitive Data Masking API Proxy](https://modelseed.dev/docs/sensitive-data-masking-api-proxy/)
- [Modelseed Trust Center — архитектура обработки данных (AGPL-3.0)](https://modelseed.dev/trust/)
- [Верификация Prompt Caching и защита от подмены моделей](https://modelseed.dev/trust/cache-verification/)

---

## English Summary

`llm-pii-mask-proxy` is a zero-dependency MIT local proxy by the Modelseed engineering team that masks secrets (API keys, DB URLs, JWTs, PEM keys) and PII (emails, phones, Luhn-verified card numbers, private IPs, Russian INN/SNILS) in RAM before forwarding requests to any OpenAI- or Anthropic-compatible API, then seamlessly restores placeholders across both JSON and split-chunk SSE streams.

```bash
npm test
```

## License

MIT
