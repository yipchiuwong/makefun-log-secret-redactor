# Fastest Log Secret Redactor

make.fun bounty entry. Reads the log in `/input` (the only file there),
writes the sanitized log to `/output/<id>.out`, leaving every other
byte untouched.

Three patterns, applied to the whole text in the brief's order:

1. `/(sk|pk|mfk)_[A-Za-z0-9_-]{12,}/g` -> `[KEY]`
2. `/[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}/g` -> `[EMAIL]`
3. `/\b(?:\d{4}[- ]?){3}\d{4}\b/g` -> `[CARD]`

The file is read and written as latin1 so every byte round-trips 1:1;
all pattern characters are ASCII, so the output matches a UTF-8 run
byte for byte. Verified against the kit's public examples
(ex1-brief, ex2-edges, ex3-blank-lines, p1-practice): all match.

Local check: `node main.ts <input> <output>` runs the same redaction
on named files.
