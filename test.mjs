// Self-test: node test.mjs
// Runs main.ts as a subprocess on batched cases plus special inputs
// (empty file, no trailing newline, CRLF, very long line).

import { execFileSync } from "node:child_process";
import { mkdtempSync, readFileSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

const here = dirname(fileURLToPath(import.meta.url));
const dir = mkdtempSync(join(tmpdir(), "redactor-test-"));
const inPath = join(dir, "in.log");
const outPath = join(dir, "out.log");

function run(input) {
  writeFileSync(inPath, input, "utf8");
  execFileSync(process.execPath, [join(here, "main.ts"), inPath, outPath]);
  return readFileSync(outPath, "utf8");
}

// [input, expected] — one case per line, batched into a single file.
const cases = [
  // Spec examples
  ["user=alice@example.com", "user=[EMAIL]"],
  ["card=4111-1111-1111-1111", "card=[CARD]"],
  ["password=hunter2", "password=[SECRET]"],
  ["ip=192.168.1.10", "ip=[IP]"],

  // Email
  ["mail bob.smith+tag@mail.example.co.uk ok", "mail [EMAIL] ok"],
  ["contact <alice@example.com>.", "contact <[EMAIL]>."],
  ["mailto:alice@example.com", "mailto:[EMAIL]"],
  ["a@b.co", "[EMAIL]"],
  ["not an email alice@example", "not an email alice@example"],
  ["not an email alice@.com", "not an email alice@.com"],
  ["用户 alice@example.com 登录", "用户 [EMAIL] 登录"],

  // Cards
  ["pay 4111 1111 1111 1111 done", "pay [CARD] done"],
  ["pay 4111.1111.1111.1111 done", "pay [CARD] done"],
  ["amex 3782 822463 10005 done", "amex [CARD] done"],
  ["bare 4111111111111111 done", "bare [CARD] done"],
  ["bare non-luhn 4111111111111112 stays", "bare non-luhn 4111111111111112 stays"],
  ["card=4111111111111112", "card=[CARD]"],
  ["short 4111-1111-1111 stays", "short 4111-1111-1111 stays"],
  ["long 4111-1111-1111-1111-1 stays", "long 4111-1111-1111-1111-1 stays"],

  // SSN
  ["ssn 123-45-6789 end", "ssn [SSN] end"],
  ["ssn 123 45 6789 end", "ssn [SSN] end"],
  ["ssn=123456789", "ssn=[SSN]"],
  ["partial 123-45-678 stays", "partial 123-45-678 stays"],

  // Phone
  ["call 555-123-4567 now", "call [PHONE] now"],
  ["call (555) 123-4567 now", "call [PHONE] now"],
  ["call +1-555-123-4567 now", "call [PHONE] now"],
  ["call +1 (555) 123-4567 now", "call [PHONE] now"],
  ["call 555.123.4567 now", "call [PHONE] now"],
  ["call 555 123 4567 now", "call [PHONE] now"],
  ["call +86 138 0013 8000 now", "call [PHONE] now"],
  ["call +44 20 7946 0958 now", "call [PHONE] now"],
  ["call 555-123-4567 x89 now", "call [PHONE] now"],
  ["phone=5551234567", "phone=[PHONE]"],
  ["short 555-1234 stays", "short 555-1234 stays"],
  ["call +8613800138000 now", "call [PHONE] now"],
  ["call +15551234567 now", "call [PHONE] now"],

  // IPv4
  ["host 10.0.0.1:8080 up", "host [IP]:8080 up"],
  ["net 172.16.0.0/12 up", "net [IP]/12 up"],
  ["bad 999.1.1.1 stays", "bad 999.1.1.1 stays"],
  ["version 1.2.3.4.5 stays", "version 1.2.3.4.5 stays"],
  ["ping 8.8.8.8.", "ping [IP]."],

  // JWT / AWS / sk-
  [
    "jwt eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c end",
    "jwt [JWT] end",
  ],
  ["two-part eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0 stays", "two-part eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0 stays"],
  ["aws AKIAIOSFODNN7EXAMPLE end", "aws [AWS_KEY] end"],
  ["aws ASIAIOSFODNN7EXAMPLE end", "aws [AWS_KEY] end"],
  ["aws akiaiosfodnn7example stays", "aws akiaiosfodnn7example stays"],
  ["aws AKIA123 stays", "aws AKIA123 stays"],
  ["key sk-1234567890abcdefghij end", "key [API_KEY] end"],
  ["key sk-proj-1234567890abcdefghij end", "key [API_KEY] end"],
  ["key sk-ant-api03-1234567890abcdefghij end", "key [API_KEY] end"],
  ["key sk-short stays", "key sk-short stays"],
  ["key SK-1234567890ABCDEFGHIJ stays", "key SK-1234567890ABCDEFGHIJ stays"],

  // Secret key-value pairs
  ["passwd: hunter2", "passwd: [SECRET]"],
  ["secret = abc123", "secret = [SECRET]"],
  ["token=abc123def456", "token=[SECRET]"],
  ["GET /x?api_key=abc123&next=1", "GET /x?api_key=[SECRET]&next=1"],
  ['{"password": "hunter2", "user": "alice"}', '{"password": "[SECRET]", "user": "alice"}'],
  ["password='hunter2'", "password='[SECRET]'"],
  ["X-Api-Key: abc123def456", "X-Api-Key: [SECRET]"],
  ["client_secret=abc123; scope=read", "client_secret=[SECRET]; scope=read"],
  ["access_token=eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.signature1", "access_token=[SECRET]"],
  ["api_key=sk-1234567890abcdefghij", "api_key=[SECRET]"],
  ["password=hunter2, user=alice", "password=[SECRET], user=alice"],
  ["(password=hunter2)", "(password=[SECRET])"],
  ["the password=hunter2.", "the password=[SECRET]."],
  ["password=", "password="],
  ["password=[SECRET]", "password=[SECRET]"],
  ["password=***", "password=***"],
  ["password=null", "password=null"],
  ["token_type=Bearer", "token_type=Bearer"],
  ["tokens=123", "tokens=123"],
  ["<password>hunter2</password>", "<password>[SECRET]</password>"],
  ["PASSWORD=hunter2", "PASSWORD=[SECRET]"],
  ["apiKey=abc123def456", "apiKey=[SECRET]"],
  ["accessToken=abc123def456", "accessToken=[SECRET]"],
  ["token=abc123==", "token=[SECRET]"],
  ['password: "hunter2"', 'password: "[SECRET]"'],

  // Bearer
  ["Authorization: Bearer abc123def456ghi789", "Authorization: Bearer [TOKEN]"],
  [
    "Authorization: Bearer eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.signature1",
    "Authorization: Bearer [TOKEN]",
  ],
  ["authorization: bearer abc123def456", "authorization: bearer [TOKEN]"],
  ["sent Bearer abc123def456ghi789 today", "sent Bearer [TOKEN] today"],
  ["Bearer bonds are debt", "Bearer bonds are debt"],

  // Already masked / nothing secret
  ["user=[EMAIL] card=[CARD] ip=[IP]", "user=[EMAIL] card=[CARD] ip=[IP]"],
  ["2026-12-17 14:00 INFO order 1234567890123 shipped", "2026-12-17 14:00 INFO order 1234567890123 shipped"],
  ["plain log line, nothing to hide", "plain log line, nothing to hide"],

  // Several secrets on one line
  [
    "login user=alice@example.com ip=192.168.1.10 password=hunter2 card=4111-1111-1111-1111",
    "login user=[EMAIL] ip=[IP] password=[SECRET] card=[CARD]",
  ],
];

let passed = 0;
let failed = 0;
function check(name, input, expected) {
  const got = run(input);
  if (got === expected) {
    passed++;
  } else {
    failed++;
    console.log(`FAIL ${name}\n  input:    ${JSON.stringify(input)}\n  expected: ${JSON.stringify(expected)}\n  got:      ${JSON.stringify(got)}`);
  }
}

const batched = run(cases.map((c) => c[0]).join("\n") + "\n").split("\n");
cases.forEach(([input, expected], i) => {
  if (batched[i] === expected) {
    passed++;
  } else {
    failed++;
    console.log(`FAIL case ${i + 1}\n  input:    ${JSON.stringify(input)}\n  expected: ${JSON.stringify(expected)}\n  got:      ${JSON.stringify(batched[i])}`);
  }
});

check("empty input", "", "");
check("no trailing newline", "password=hunter2", "password=[SECRET]");
check("trailing newline kept", "password=hunter2\n", "password=[SECRET]\n");
check("CRLF kept", "user=alice@example.com\r\nip=10.0.0.1\r\n", "user=[EMAIL]\r\nip=[IP]\r\n");
check("blank lines kept", "\n\npassword=hunter2\n\n", "\n\npassword=[SECRET]\n\n");
const longLine = "x".repeat(200000) + " password=hunter2 " + "y".repeat(200000);
check("very long line", longLine, "x".repeat(200000) + " password=[SECRET] " + "y".repeat(200000));

console.log(`${passed} passed, ${failed} failed, ${passed + failed} total`);
process.exit(failed === 0 ? 0 : 1);
