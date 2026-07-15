/**
 * Content-hash first-party CSS/JS so template links can be cache-busted
 * with `?v=<hash>`. This lets the service worker (stale-while-revalidate)
 * fetch fresh assets after every deploy instead of serving stale copies.
 *
 * Keys are asset paths relative to `src/assets` (e.g. "css/styles.css"),
 * so templates reference them as `{{ assets['css/styles.css'] }}`.
 *
 * CSS `@import` partials are folded into the parent's hash input so a change
 * to an imported partial busts the parent's version too.
 */
const fs = require("fs");
const path = require("path");
const crypto = require("crypto");

const ASSETS_DIR = path.join(__dirname, "..", "assets");

function sha1(buf) {
  return crypto.createHash("sha1").update(buf).digest("hex").slice(0, 10);
}

// Return combined content of a CSS file plus any @import'd partials (recursive).
const cssCache = new Map();
function readCssWithImports(file, seen) {
  seen = seen || new Set();
  const abs = path.resolve(file);
  if (seen.has(abs)) return "";
  seen.add(abs);
  let src;
  try {
    src = fs.readFileSync(abs, "utf8");
  } catch (e) {
    return "";
  }
  let combined = src;
  const importRe = /@import\s+(?:url\(\s*)?["']?([^"')]+)["']?\s*\)?[^;]*;/g;
  let m;
  while ((m = importRe.exec(src)) !== null) {
    const spec = m[1].trim();
    if (/^https?:/i.test(spec) || spec.startsWith("//")) continue; // remote import — leave alone
    const importedPath = path.resolve(path.dirname(abs), spec);
    combined += "\n/*@import " + spec + "*/\n" + readCssWithImports(importedPath, seen);
  }
  return combined;
}

function collect(dir, out) {
  let entries;
  try {
    entries = fs.readdirSync(dir, { withFileTypes: true });
  } catch (e) {
    return;
  }
  for (const entry of entries) {
    const full = path.join(dir, entry.name);
    if (entry.isDirectory()) {
      collect(full, out);
      continue;
    }
    const rel = path.relative(ASSETS_DIR, full).split(path.sep).join("/");
    if (/\.css$/i.test(entry.name)) {
      out[rel] = sha1(readCssWithImports(full));
    } else if (/\.js$/i.test(entry.name)) {
      out[rel] = sha1(fs.readFileSync(full));
    }
  }
}

const map = {};
collect(ASSETS_DIR, map);

module.exports = map;
