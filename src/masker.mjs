function luhnValid(digits) {
  let sum = 0;
  let alt = false;
  for (let i = digits.length - 1; i >= 0; i--) {
    let n = digits.charCodeAt(i) - 48;
    if (alt) {
      n *= 2;
      if (n > 9) n -= 9;
    }
    sum += n;
    alt = !alt;
  }
  return sum % 10 === 0;
}

const SECRET_RULES = [
  { tag: 'PEM', rx: /-----BEGIN [A-Z0-9 ]+ PRIVATE KEY-----[\s\S]*?-----END [A-Z0-9 ]+ PRIVATE KEY-----/g },
  { tag: 'DB_URL', rx: /\b(?:postgres(?:ql)?|mysql|mongodb(?:\+srv)?|redis|amqp):\/\/[^:\s"']+:[^@\s"']+@[^\s"'<>]+/gi },
  { tag: 'JWT', rx: /\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b/g },
  { tag: 'API_KEY', rx: /\b(?:sk-[A-Za-z0-9_-]{16,}|gh[pousr]_[A-Za-z0-9]{20,}|AKIA[0-9A-Z]{16}|AIza[0-9A-Za-z_-]{30,})\b/g },
];

const PII_RULES = [
  { tag: 'EMAIL', rx: /\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b/g },
  { tag: 'SNILS', rx: /\b\d{3}-\d{3}-\d{3}[ -]\d{2}\b/g },
  { tag: 'INN', rx: /(?<=(?:ИНН|INN)\s*[:#№]?\s*)\d{10}(?:\d{2})?\b/gi },
  { tag: 'PHONE', rx: /(?:\+7|(?<!\d)8)[\s-]?\(?\d{3}\)?[\s-]?\d{3}[\s-]?\d{2}[\s-]?\d{2}\b/g },
  {
    tag: 'CARD',
    rx: /\b(?:\d{4}[\s-]?){3}\d{4}\b/g,
    validate: match => {
      const digits = match.replace(/\D/g, '');
      return digits.length === 16 && luhnValid(digits);
    },
  },
  {
    tag: 'PRIV_IP',
    rx: /\b(?:10\.\d{1,3}\.\d{1,3}\.\d{1,3}|192\.168\.\d{1,3}\.\d{1,3}|172\.(?:1[6-9]|2\d|3[0-1])\.\d{1,3}\.\d{1,3})\b/g,
  },
];

const PLACEHOLDER_RX = /<<MS_MASK_[A-Z_]+_\d+>>/g;

export function createMaskVault({ mode = 'all' } = {}) {
  const valueToToken = new Map();
  const tokenToValue = new Map();
  const counters = new Map();

  const rules =
    mode === 'secrets'
      ? SECRET_RULES
      : mode === 'pii'
        ? PII_RULES
        : [...SECRET_RULES, ...PII_RULES];

  function intern(tag, raw) {
    const existing = valueToToken.get(raw);
    if (existing) return existing;
    const next = (counters.get(tag) || 0) + 1;
    counters.set(tag, next);
    const token = `<<MS_MASK_${tag}_${next}>>`;
    valueToToken.set(raw, token);
    tokenToValue.set(token, raw);
    return token;
  }

  function maskText(text) {
    if (typeof text !== 'string' || !text) return text;
    let out = text;
    for (const rule of rules) {
      out = out.replace(rule.rx, match => {
        if (rule.validate && !rule.validate(match)) return match;
        return intern(rule.tag, match);
      });
    }
    return out;
  }

  function maskObject(val) {
    if (typeof val === 'string') return maskText(val);
    if (Array.isArray(val)) return val.map(maskObject);
    if (val && typeof val === 'object') {
      const next = {};
      for (const [k, v] of Object.entries(val)) {
        // Never alter model IDs or protocol metadata fields
        if (k === 'model' || k === 'role' || k === 'type' || k === 'prompt_cache_key') {
          next[k] = v;
        } else {
          next[k] = maskObject(v);
        }
      }
      return next;
    }
    return val;
  }

  function unmaskText(text) {
    if (typeof text !== 'string' || tokenToValue.size === 0) return text;
    return text.replace(PLACEHOLDER_RX, token => tokenToValue.get(token) ?? token);
  }

  function unmaskJsonString(rawJsonText) {
    if (tokenToValue.size === 0) return rawJsonText;
    // Escape replacement values cleanly for JSON string context
    return rawJsonText.replace(PLACEHOLDER_RX, token => {
      const orig = tokenToValue.get(token);
      if (orig === undefined) return token;
      return JSON.stringify(orig).slice(1, -1);
    });
  }

  function createStreamUnmasker({ jsonEscape = false } = {}) {
    let carry = '';
    const MAX_TOKEN_LEN = 40;
    const apply = s => (jsonEscape ? unmaskJsonString(s) : unmaskText(s));
    return {
      push(chunk) {
        if (tokenToValue.size === 0) return chunk;
        const combined = carry + chunk;
        const replaced = apply(combined);
        const lastOpen = replaced.lastIndexOf('<<');
        if (lastOpen !== -1 && replaced.length - lastOpen <= MAX_TOKEN_LEN && !replaced.slice(lastOpen).includes('>>')) {
          carry = replaced.slice(lastOpen);
          return replaced.slice(0, lastOpen);
        }
        carry = '';
        return replaced;
      },
      flush() {
        const rest = apply(carry);
        carry = '';
        return rest;
      },
    };
  }

  return {
    maskText,
    maskObject,
    unmaskText,
    unmaskJsonString,
    createStreamUnmasker,
    count: () => tokenToValue.size,
  };
}
