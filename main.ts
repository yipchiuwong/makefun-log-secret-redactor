import { readdirSync, readFileSync, writeFileSync } from "node:fs";

// Fastest Log Secret Redactor (make.fun bounty).
// The brief's three patterns, applied to the whole text in order:
// keys, then emails, then cards. latin1 keeps every byte 1:1, and all
// pattern characters are ASCII, so output bytes match a UTF-8 run.
const KEYS = /(sk|pk|mfk)_[A-Za-z0-9_-]{12,}/g;
const EMAILS = /[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}/g;
const CARDS = /\b(?:\d{4}[- ]?){3}\d{4}\b/g;

function redact(text: string): string {
  return text
    .replace(KEYS, "[KEY]")
    .replace(EMAILS, "[EMAIL]")
    .replace(CARDS, "[CARD]");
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
