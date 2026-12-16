// Fastest Log Secret Redactor
// Usage: node main.ts <input-file> <output-file>
//
// The file is read/written as latin1 so every non-secret byte round-trips
// exactly (including UTF-8 text and stray non-UTF-8 bytes); only the ASCII
// secret spans are replaced.
//
// Strategy: a sequence of simple regex passes in priority order (context
// rules before bare-pattern rules), each gated by a cheap trigger test so
// clean inputs skip most passes. Simple patterns let the regex engine use
// fast literal search, and most passes use plain string replacement with
// no per-match callback.

import { readFileSync, writeFileSync } from "node:fs";

// Keys whose value is always a secret. Compound keys allow `_`, `-` or a
// space as separator (api_key / api-key / "api key" / apiKey).
const SECRET_KEY =
  "(?:aws[_ -]?secret[_ -]?access[_ -]?key" +
  "|client[_ -]?secret|secret[_ -]?key|private[_ -]?key" +
  "|access[_ -]?token|refresh[_ -]?token|id[_ -]?token|auth[_ -]?token" +
  "|api[_ -]?key|x-api-key|session[_ -]?id" +
  "|password|passwd|pwd|secret|token|credentials?)";

// Authorization: Bearer <token> (scheme word and spacing preserved)
const BEARER_AUTH =
  /(?<prefix>(?<![A-Za-z0-9])authorization["']?[ \t]*[:=][ \t]*bearer[ \t]+)[A-Za-z0-9_~+/=-]+(?:\.[A-Za-z0-9_~+/=-]+)*/gi;

// <password>value</password> style XML elements
const XML_SECRET = new RegExp(
  String.raw`<(?<key>${SECRET_KEY})>(?<value>[^<\r\n]+)</\k<key>>`,
  "gi",
);

// secret/password/token/api_key/... key-value pairs. The value may be
// double-quoted, single-quoted, or bare (bare values end at whitespace or
// one of , ; & ] } ) > so neighbouring fields/punctuation survive).
const KV_SECRET = new RegExp(
  String.raw`(?<prefix>(?<![A-Za-z0-9])["']?${SECRET_KEY}["']?[ \t]*[:=][ \t]*)(?<value>"(?:\\.|[^"\\\r\n])*"|'(?:\\.|[^'\\\r\n])*'|[^\s,;&\]}\)>]+)`,
  "gi",
);

// Labelled fields whose bare value would otherwise be ambiguous
// (ungrouped card / SSN / phone digits).
const LABEL_CARD =
  /(?<prefix>(?<![A-Za-z0-9])["']?(?:credit[_ -]?card|card|cc)["']?[ \t]*[:=][ \t]*["']?)\d(?:[ -]?\d){12,18}(?![0-9A-Za-z])/gi;
const LABEL_SSN =
  /(?<prefix>(?<![A-Za-z0-9])["']?ssn["']?[ \t]*[:=][ \t]*["']?)\d{3}[- .]?\d{2}[- .]?\d{4}(?![0-9A-Za-z])/gi;
const LABEL_PHONE =
  /(?<prefix>(?<![A-Za-z0-9])["']?(?:phone|telephone|tel|mobile|cell)["']?[ \t]*[:=][ \t]*["']?)(?<value>\+?\d[\d .()-]{5,}\d)/gi;

// Email. Trailing sentence punctuation is not part of the address.
const EMAIL =
  /(?<![A-Za-z0-9._%+-])[A-Za-z0-9](?:[A-Za-z0-9._%+-]*[A-Za-z0-9])?@[A-Za-z0-9](?:[A-Za-z0-9-]*[A-Za-z0-9])?(?:\.[A-Za-z0-9](?:[A-Za-z0-9-]*[A-Za-z0-9])?)*\.[A-Za-z]{2,24}(?![A-Za-z0-9-])/g;

// JWT: three base64url segments, header segment starts with eyJ.
const JWT =
  /(?<![A-Za-z0-9_-])eyJ[A-Za-z0-9_-]{5,}\.[A-Za-z0-9_-]{4,}\.[A-Za-z0-9_-]{4,}={0,2}(?![A-Za-z0-9_-])/g;

// AWS access key id (AKIA = long-term, ASIA = temporary), exact case.
const AWS_KEY = /(?<![A-Za-z0-9])(?:AKIA|ASIA)[0-9A-Z]{16}(?![A-Za-z0-9])/g;

// sk- style API keys (incl. sk-proj-... / sk-ant-...), at least 12 chars
// after "sk-", exact lowercase prefix.
const SK_KEY =
  /(?<![A-Za-z0-9_-])sk-[A-Za-z0-9][A-Za-z0-9_-]{10,}[A-Za-z0-9](?![A-Za-z0-9_-])/g;

// Payment cards, grouped forms: 4-4-4-4, Amex 4-6-5, Diners 4-6-4.
const CARD_GROUPED =
  /(?<![0-9A-Za-z])(?<!\d[- .])(?:(?:\d{4}[- .]){3}\d{4}|\d{4}[- .]\d{6}[- .]\d{5}|\d{4}[- .]\d{6}[- .]\d{4})(?![0-9A-Za-z])(?![- .]\d)/g;
// Bare 13-19 digit runs must pass Luhn (callback below) so order ids and
// timestamps survive.
const CARD_BARE = /(?<![0-9A-Za-z])\d{13,19}(?![0-9A-Za-z])/g;

// IPv4 with valid octets baked into the pattern. A trailing sentence dot
// or :port / /cidr suffix is preserved.
const OCTET = "(?:25[0-5]|2[0-4]\\d|1\\d\\d|[1-9]?\\d)";
const IPV4 = new RegExp(
  String.raw`(?<![0-9.])${OCTET}\.${OCTET}\.${OCTET}\.${OCTET}(?!\d)(?!\.\d)`,
  "g",
);

// SSN: 3-2-4 with - space or . separators.
const SSN =
  /(?<![0-9A-Za-z])(?<!\d[- .])\d{3}[- .]\d{2}[- .]\d{4}(?![0-9A-Za-z])(?![- .]\d)/g;

// Phone: international +CC (grouped or contiguous), or NANP form
// (optional leading 1, area code optionally parenthesised).
// An extension (x123 / ext. 123) is treated as part of the number.
const PHONE =
  /(?<![0-9A-Za-z])\+\d{8,15}(?![0-9A-Za-z])|(?<![0-9A-Za-z])\+\d{1,3}(?:[- .]\(?\d{2,4}\)?){2,5}(?![0-9A-Za-z])(?![- .]\d)(?:[ ]?(?:ext\.?|x)[ ]?\d{1,6})?|(?<![0-9A-Za-z])(?<!\d[- .])(?:1[- .])?(?:\(\d{3}\)[ ]?|\d{3}[- .])\d{3}[- .]\d{4}(?![0-9A-Za-z])(?![- .]\d)(?:[ ]?(?:ext\.?|x)[ ]?\d{1,6})?/gi;

// Standalone "Bearer <token>" outside an Authorization header, only when
// the token is long/structured enough not to be an English word.
const BEARER_BARE =
  /(?<prefix>(?<![A-Za-z0-9])bearer[ \t]+)(?=[A-Za-z0-9._~+/=-]*[0-9._~+/=-])[A-Za-z0-9_~+/=-]{10,}(?:\.[A-Za-z0-9_~+/=-]+)*/gi;

function luhnValid(digits: string): boolean {
  let sum = 0;
  let double = false;
  for (let i = digits.length - 1; i >= 0; i--) {
    let d = digits.charCodeAt(i) - 48;
    if (double) {
      d *= 2;
      if (d > 9) d -= 9;
    }
    sum += d;
    double = !double;
  }
  return sum % 10 === 0;
}

// Values that are already masked, or obvious non-secrets, stay untouched.
function isPlaceholder(value: string): boolean {
  return (
    value === "" ||
    /^\[[A-Za-z][A-Za-z_]*\]$/.test(value) ||
    /^\*+$/.test(value) ||
    /^x+$/i.test(value) ||
    /^<[^>]*>$/.test(value) ||
    /^(?:null|none|undefined|true|false|redacted|masked)$/i.test(value)
  );
}

function redactKvValue(raw: string): string {
  const quote = raw[0];
  if (quote === '"' || quote === "'") {
    const inner = raw.slice(1, -1);
    if (isPlaceholder(inner)) return raw;
    return quote + "[SECRET]" + quote;
  }
  // Already-masked bare values: [SECRET], [REDACTED], *** ...
  if (quote === "[" || quote === "*") return raw;
  // Trailing sentence punctuation belongs to the log line, not the secret.
  let end = raw.length;
  while (end > 0 && ".!?".includes(raw[end - 1])) end--;
  const value = end === raw.length ? raw : raw.slice(0, end);
  if (value === "") return raw;
  // Placeholder words are short and all-letters; skip the full check
  // for ordinary secret-shaped values.
  if (value.length <= 9 && /^[A-Za-z]+$/.test(value) && isPlaceholder(value)) {
    return raw;
  }
  if (value[0] === "<" && isPlaceholder(value)) return raw;
  return "[SECRET]" + raw.slice(end);
}

function digitCount(s: string): number {
  let n = 0;
  for (let i = 0; i < s.length; i++) {
    const c = s.charCodeAt(i);
    if (c >= 48 && c <= 57) n++;
  }
  return n;
}

function redact(text: string): string {
  let out = text;

  if (/authorization/i.test(out)) {
    out = out.replace(BEARER_AUTH, "$<prefix>[TOKEN]");
  }
  if (out.includes("</")) {
    out = out.replace(XML_SECRET, (match, ...rest: unknown[]) => {
      const g = rest[rest.length - 1] as Record<string, string>;
      return isPlaceholder(g.value)
        ? match
        : "<" + g.key + ">[SECRET]</" + g.key + ">";
    });
  }
  if (/password|passwd|pwd|secret|token|api|credential|session/i.test(out)) {
    out = out.replace(KV_SECRET, (_match, ...rest: unknown[]) => {
      const g = rest[rest.length - 1] as Record<string, string>;
      return g.prefix + redactKvValue(g.value);
    });
  }
  if (/card|cc/i.test(out)) out = out.replace(LABEL_CARD, "$<prefix>[CARD]");
  if (/ssn/i.test(out)) out = out.replace(LABEL_SSN, "$<prefix>[SSN]");
  if (/phone|telephone|tel|mobile|cell/i.test(out)) {
    out = out.replace(LABEL_PHONE, (match, ...rest: unknown[]) => {
      const g = rest[rest.length - 1] as Record<string, string>;
      const digits = digitCount(g.value);
      if (digits < 7 || digits > 15) return match;
      let end = g.value.length;
      while (end > 0 && " .".includes(g.value[end - 1])) end--;
      return g.prefix + "[PHONE]" + g.value.slice(end);
    });
  }
  if (out.includes("@")) out = out.replace(EMAIL, "[EMAIL]");
  if (out.includes("eyJ")) out = out.replace(JWT, "[JWT]");
  if (out.includes("AKIA") || out.includes("ASIA")) {
    out = out.replace(AWS_KEY, "[AWS_KEY]");
  }
  if (out.includes("sk-")) out = out.replace(SK_KEY, "[API_KEY]");
  if (/\d/.test(out)) {
    out = out.replace(CARD_GROUPED, "[CARD]");
    out = out.replace(CARD_BARE, (match) =>
      luhnValid(match) ? "[CARD]" : match,
    );
    out = out.replace(IPV4, "[IP]");
    out = out.replace(SSN, "[SSN]");
    out = out.replace(PHONE, (match) => {
      // NANP and contiguous +CC forms are length-valid by construction;
      // only grouped international numbers can exceed 15 digits.
      if (match[0] !== "+" || !/[- .]/.test(match)) return "[PHONE]";
      const extAt = match.search(/(?:ext\.?|x)[ ]?\d{1,6}$/i);
      const digits = digitCount(extAt >= 0 ? match.slice(0, extAt) : match);
      return digits >= 7 && digits <= 15 ? "[PHONE]" : match;
    });
  }
  if (/bearer/i.test(out)) {
    out = out.replace(BEARER_BARE, "$<prefix>[TOKEN]");
  }
  return out;
}

const inputPath = process.argv[2];
const outputPath = process.argv[3];
if (!inputPath || !outputPath) {
  console.error("usage: node main.ts <input-file> <output-file>");
  process.exit(2);
}

const input = readFileSync(inputPath, "latin1");
writeFileSync(outputPath, redact(input), "latin1");
