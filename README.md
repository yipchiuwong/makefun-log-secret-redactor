# Fastest Log Secret Redactor

Redacts secrets from log files, preserving keys, labels, punctuation and
every non-secret byte exactly.

## Usage

```sh
node main.ts <input-file> <output-file>
```

- Node 22+, single file, Node built-in modules only, no network.
- Input is read and output written as latin1, so UTF-8 text and any stray
  non-UTF-8 bytes round-trip byte-for-byte; only ASCII secret spans change.
- Empty input produces empty output. A missing final newline stays missing;
  CRLF line endings are preserved.

## What is redacted

| Type | Replacement |
| --- | --- |
| Email address | `[EMAIL]` |
| Payment card | `[CARD]` |
| SSN | `[SSN]` |
| Phone number | `[PHONE]` |
| IPv4 address | `[IP]` |
| JWT | `[JWT]` |
| AWS access key id (`AKIA…` / `ASIA…`) | `[AWS_KEY]` |
| `sk-…` API key | `[API_KEY]` |
| Value of a secret key (`password`, `secret`, `token`, `api_key`, …) | `[SECRET]` |
| `Authorization: Bearer <token>` | `Bearer [TOKEN]` |

Examples: `user=alice@example.com` → `user=[EMAIL]`,
`card=4111-1111-1111-1111` → `card=[CARD]`,
`password=hunter2` → `password=[SECRET]`,
`ip=192.168.1.10` → `ip=[IP]`.

## How it works

A sequence of simple regex passes in priority order — context rules
(Bearer header, secret key/value pairs, labelled fields) before
bare-pattern rules — each gated by a cheap trigger test so clean inputs
skip most passes. Context-first ordering means `api_key=sk-…` becomes
`api_key=[SECRET]` and `Authorization: Bearer eyJ…` becomes
`Authorization: Bearer [TOKEN]`. Most passes use plain string replacement
with no per-match callback.

## Ambiguity decisions

The spec leaves several formats open; these are the defensive choices made
(correctness of the common cases first, malformed look-alikes left alone):

- **Cards / Luhn.** Grouped forms (4-4-4-4, Amex 4-6-5, Diners 4-6-4,
  separated by `-`, space or `.`) are redacted on shape alone, without a
  Luhn check, because test/fake card numbers in logs often fail Luhn.
  A bare 13–19 digit run must pass Luhn, so order ids and timestamps
  survive. A `card=` / `cc=` / `credit_card=` label overrides Luhn.
  Longer grouped digit sequences are left untouched rather than partially
  redacted.
- **Phone formats.** NANP (`555-123-4567`, `(555) 123-4567`,
  `+1-555-123-4567`, dot/space separators), international grouped
  (`+86 138 0013 8000`, `+44 20 7946 0958`) and contiguous `+CC…`
  (8–15 digits) are redacted; an `x89` / `ext. 89` extension is part of
  the number. Bare 10/11-digit runs without separators or a `+` are only
  redacted behind a `phone=`/`tel=`/… label, since they are
  indistinguishable from ids. NANP area/exchange validity is not enforced
  (fictional 555 numbers must still redact).
- **SSN.** `123-45-6789` with `-`, space or `.` separators; ungrouped
  9 digits only behind an `ssn=` label. Area/group/serial validity ranges
  are not enforced.
- **JWT.** Exactly three base64url segments and the header segment must
  start with `eyJ`; two-segment look-alikes and unsigned (empty
  signature) tokens are left alone. Optional `=` padding is included.
- **`sk-` keys.** Exact lowercase `sk-` plus at least 12 characters
  (letters, digits, `-`, `_`), covering `sk-proj-…` / `sk-ant-…`.
  Shorter or uppercase `SK-…` strings are left alone.
- **AWS keys.** `AKIA` (long-term) and `ASIA` (temporary) plus 16
  uppercase/digit characters, exact case.
- **Bearer tokens.** In an `Authorization:` header any token-shaped value
  is redacted, preserving the scheme word's case and spacing. A
  standalone `Bearer …` is only redacted when the token is at least 10
  characters and contains a digit or symbol, so "Bearer bonds" survives.
  Token charset is `A-Za-z0-9._~+/=-`; trailing `,`/`;`/sentence `.` are
  preserved.
- **Secret key/value pairs.** Keys: `password`, `passwd`, `pwd`,
  `secret`, `token`, `api_key`/`api-key`/`api key`/`apiKey`, `x-api-key`,
  `access_token`, `refresh_token`, `id_token`, `auth_token`,
  `client_secret`, `secret_key`, `private_key`,
  `aws_secret_access_key`, `session_id`, `credential(s)` (compound keys
  also in camelCase). Delimiter is `=` or `:` with optional spaces/tabs
  (never across lines). Quoted values keep their quotes. Bare values end
  at whitespace or one of `, ; & ] } ) >`, so query strings and cookie
  lists keep their neighbouring fields; trailing `.`/`!`/`?` sentence
  punctuation is preserved. Empty values and placeholders (`[SECRET]`,
  `***`, `null`, …) are left untouched, as are non-secret look-alikes
  such as `token_type=Bearer` and `tokens=123`. XML elements such as
  `<password>…</password>` are also redacted.
- **Email.** ASCII addresses with a dotted domain and a 2+ letter TLD;
  trailing sentence punctuation and surrounding `<>` are preserved.
- **IPv4.** Each octet must be 0–255 (`999.1.1.1` is left alone);
  `:port` and `/cidr` suffixes and a trailing sentence dot are preserved,
  and version strings like `1.2.3.4.5` are not partially redacted.
- **Already-masked text** (`[EMAIL]`, `[SECRET]`, `***`, …) is unchanged,
  so running the tool twice is a no-op.

## Tests

```sh
node test.mjs
```

92 cases covering every secret type, the spec examples, malformed
look-alikes, already-masked text, multiple secrets per line, empty input,
missing trailing newline, CRLF, and a 400 KB single line.

## Performance

Measured locally (Node 24, this machine): a generated 38.5 MB log with
200,000 lines × 5 secrets each redacts in ~2.1 s; a 22.8 MB log with no
secrets in ~0.8 s.

## License

MIT — see `LICENSE`.
