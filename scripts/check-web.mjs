// Static + behavioral checks for web/app.js (no DOM, no network).
import { readFileSync } from "node:fs";
import vm from "node:vm";
import assert from "node:assert/strict";

const src = readFileSync(new URL("../web/app.js", import.meta.url), "utf8");
const html = readFileSync(
  new URL("../web/index.html", import.meta.url),
  "utf8",
);

// Host bridge rules: classic deferred script, no inline scripts, no modules, no data: URLs.
assert.ok(
  !/type\s*=\s*["']module["']/i.test(html),
  "index.html must not use type=module",
);
assert.ok(
  !/<script(?![^>]*\bsrc=)[^>]*>/i.test(html),
  "index.html must not contain inline scripts",
);
assert.ok(!/data:/i.test(html + src), "no data: URLs allowed");
assert.ok(
  !/100vh/.test(
    readFileSync(new URL("../web/app.css", import.meta.url), "utf8"),
  ),
  "no 100vh",
);

// Behavioral test of suggestSafePrefix extracted from source.
const setMatch = src.match(/const BROAD_PREFIXES = new Set\(\[[\s\S]*?\]\);/);
const fnMatch = src.match(
  /function suggestSafePrefix\(ua\) \{[\s\S]*?\n  \}\n/,
);
assert.ok(setMatch && fnMatch, "could not extract suggestSafePrefix");
const ctx = {};
vm.createContext(ctx);
vm.runInContext(
  `${setMatch[0]}\n${fnMatch[0]}\nthis.suggestSafePrefix = suggestSafePrefix;`,
  ctx,
);
const s = ctx.suggestSafePrefix;
assert.equal(
  s(
    "Codex Desktop/0.179.0 (Windows 10.0.26300; x86_64) unknown (Codex Desktop; 26.1215.61830)",
  ),
  "Codex Desktop/",
);
assert.equal(s("codex_cli_rs/0.118.0 (Mac OS 15.3.0; arm64)"), "codex_cli_rs/");
assert.equal(s("Codex"), "");
assert.equal(s("Mozilla/5.0 (X11)"), "");
assert.equal(s("abc"), "");
assert.equal(s(""), "");

console.log("web checks passed");
