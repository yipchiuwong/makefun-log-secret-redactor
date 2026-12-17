const { readdirSync, readFileSync, writeFileSync } = (process as any).getBuiltinModule("node:fs");

// Fastest Log Secret Redactor (make.fun bounty).
// The brief's three patterns, applied to the whole text in order:
// keys, then emails, then cards. latin1 keeps every byte 1:1, and all
// pattern characters are ASCII, so output bytes match a UTF-8 run.
// The email pass anchors on "@" (in neither the local nor the domain
// character class, so each match holds exactly one) and scans outwards
// with lookup tables instead of backtracking the email regex over
// every word in the log; it produces byte-identical output.
const KEYS = /(sk|pk|mfk)_[A-Za-z0-9_-]{12,}/g;
const CARDS = /\b(?:\d{4}[- ]?){3}\d{4}\b/g;

const LOCAL_CHAR = new Uint8Array(256);
const DOM_CHAR = new Uint8Array(256);
const ALPHA_CHAR = new Uint8Array(256);

for (let c = 48; c <= 57; c++) {
  LOCAL_CHAR[c] = 1;
  DOM_CHAR[c] = 1;
}
for (let c = 65; c <= 90; c++) {
  LOCAL_CHAR[c] = 1;
  DOM_CHAR[c] = 1;
  ALPHA_CHAR[c] = 1;
}
for (let c = 97; c <= 122; c++) {
  LOCAL_CHAR[c] = 1;
  DOM_CHAR[c] = 1;
  ALPHA_CHAR[c] = 1;
}
LOCAL_CHAR[46] = 1; // .
LOCAL_CHAR[95] = 1; // _
LOCAL_CHAR[37] = 1; // %
LOCAL_CHAR[43] = 1; // +
LOCAL_CHAR[45] = 1; // -

DOM_CHAR[46] = 1; // .
DOM_CHAR[45] = 1; // -

function replaceEmails(text: string): string {
  let at = text.indexOf("@");
  if (at === -1) return text;
  const len = text.length;
  let pos = 0;
  let searchPos = 0;
  let out = "";
  while (at !== -1) {
    let start = at;
    while (start > pos && LOCAL_CHAR[text.charCodeAt(start - 1)] === 1) {
      start--;
    }
    if (start === at) {
      searchPos = at + 1;
      at = text.indexOf("@", searchPos);
      continue;
    }
    let domEnd = at + 1;
    while (domEnd < len && DOM_CHAR[text.charCodeAt(domEnd)] === 1) {
      domEnd++;
    }
    let dot = -1;
    for (let d = domEnd - 3; d >= at + 2; d--) {
      if (
        text.charCodeAt(d) === 46 &&
        ALPHA_CHAR[text.charCodeAt(d + 1)] === 1 &&
        ALPHA_CHAR[text.charCodeAt(d + 2)] === 1
      ) {
        dot = d;
        break;
      }
    }
    if (dot === -1) {
      searchPos = domEnd > at + 1 ? domEnd : at + 1;
      at = text.indexOf("@", searchPos);
      continue;
    }
    let matchEnd = dot + 3;
    while (matchEnd < domEnd && ALPHA_CHAR[text.charCodeAt(matchEnd)] === 1) {
      matchEnd++;
    }
    out += text.slice(pos, start) + "[EMAIL]";
    pos = matchEnd;
    searchPos = matchEnd;
    at = text.indexOf("@", searchPos);
  }
  if (pos === 0) return text;
  return out + text.slice(pos);
}

function redact(text: string): string {
  if (text.indexOf("k_") !== -1) text = text.replace(KEYS, "[KEY]");
  text = replaceEmails(text);
  if (/\d/.test(text)) text = text.replace(CARDS, "[CARD]");
  return text;
}

const argvIn = process.argv[2];
const argvOut = process.argv[3];
if (argvIn && argvOut) {
  writeFileSync(argvOut, redact(readFileSync(argvIn, "latin1")), "latin1");
} else {
  const inDir = process.env.MAKEFUN_INPUT_DIR || "/input";
  const outDir = process.env.MAKEFUN_OUTPUT_DIR || "/output";
  const name = readdirSync(inDir)[0];
  const text = readFileSync(inDir + "/" + name, "latin1");
  writeFileSync(outDir + "/" + name.replace(/\.in$/, ".out"), redact(text), "latin1");
}
