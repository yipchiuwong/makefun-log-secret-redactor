// Self-test: the brief's examples and edge cases from the rules.
import { execFileSync } from "node:child_process";
import { mkdtempSync, writeFileSync, readFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

const dir = mkdtempSync(join(tmpdir(), "redactor-"));
let passed = 0, failed = 0;
function check(name, input, expected) {
  const inp = join(dir, "in.txt"), out = join(dir, "out.txt");
  writeFileSync(inp, input, "latin1");
  execFileSync(process.execPath, ["main.ts", inp, out]);
  const got = readFileSync(out, "latin1");
  if (got === expected) { passed++; }
  else { failed++; console.log(`FAIL ${name}\n  in:  ${JSON.stringify(input)}\n  got: ${JSON.stringify(got)}\n  exp: ${JSON.stringify(expected)}`); }
}

check("brief", "user=alice@example.com token=sk_live_1234567890abcd card=4532-1111-2222-3333 ok=200",
  "user=[EMAIL] token=[KEY] card=[CARD] ok=200");
check("key in word", "disk_usage_bytes_total=91", "di[KEY]=91");
check("short key stays", "sk_abc pk_12345678901", "sk_abc pk_12345678901");
check("case matters", "SK_1234567890abcd Pk_1234567890abcd", "SK_1234567890abcd Pk_1234567890abcd");
check("key in email first", "john.sk_abcdefghijklmnop@corp.com", "john.[KEY]@corp.com");
check("email then card", "alice@example.com4532111122223333", "[EMAIL][CARD]");
check("tld digit", "a@b.co1", "[EMAIL]1");
check("not emails", "@alice bob@localhost carol@10.0.0.1 eve@host", "@alice bob@localhost carol@10.0.0.1 eve@host");
check("cards gaps", "4532111122223333 4532-1111 2222 3333", "[CARD] [CARD]");
check("card edges", "4532-1111-2222-3333-4444", "[CARD]-4444");
check("card glued", "x4532111122223333 _4532111122223333", "x4532111122223333 _4532111122223333");
check("non-ascii card", "é4532111122223333é", "é[CARD]é");
check("crlf kept", "token=mfk_0123456789ab\r\nnext", "token=[KEY]\r\nnext");
check("no trailing lf", "last: pk_0123456789ab", "last: [KEY]");
check("plain", "user=alice id=42 ok=200", "user=alice id=42 ok=200");

console.log(`${passed} passed, ${failed} failed`);
process.exit(failed ? 1 : 0);
