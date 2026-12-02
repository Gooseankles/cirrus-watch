// Resource Graph and Log Analytics queries written in the scans: shapes KQL
// refuses with a ParserFailure, caught here instead of in a tenant. Reads the
// source only, no Azure.
const { test } = require("node:test");
const assert = require("node:assert/strict");
const fs = require("node:fs");
const path = require("node:path");

function sources(dir) {
  return fs.readdirSync(dir, { withFileTypes: true }).flatMap((e) => {
    const p = path.join(dir, e.name);
    if (e.isDirectory()) return sources(p);
    return e.name.endsWith(".js") ? [p] : [];
  });
}

test("no query names a column inside distinct (distinct x = f(y) is a parser failure)", () => {
  const bad = [];
  for (const file of sources(path.join(__dirname, "..", "src"))) {
    fs.readFileSync(file, "utf8").split("\n").forEach((line, i) => {
      if (/\|\s*distinct\s+[A-Za-z_]\w*\s*=[^=~]/.test(line)) bad.push(`${path.relative(path.join(__dirname, ".."), file)}:${i + 1}`);
    });
  }
  assert.deepEqual(bad, []);
});

// first and last are reserved in KQL: `summarize last = max(TimeGenerated)` is a syntax error (400 BadArgumentError
// from the Logs Query API). Bracket the name, ['last'], and the column is still called last.
test("no query names a column first or last without brackets", () => {
  const bad = [];
  for (const file of sources(path.join(__dirname, "..", "src"))) {
    fs.readFileSync(file, "utf8").split("\n").forEach((line, i) => {
      if (/(^|[\s,(])(first|last)\s*=\s*(max|min|arg_max|arg_min|any|take_any|count|sum|avg|dcount)\(/.test(line)) bad.push(`${path.relative(path.join(__dirname, ".."), file)}:${i + 1}`);
    });
  }
  assert.deepEqual(bad, []);
});

// union * splits a column whose type differs between tables (_ResourceId_string, _ResourceId_dynamic) and the query
// fails with a SemanticError in such a workspace; find with typed columns merges them.
test("the Log Analytics data query reads all tables with find and typed columns, not union *", () => {
  const src = fs.readFileSync(path.join(__dirname, "..", "src", "tools", "logAnalytics.js"), "utf8");
  const q = src.match(/const DATA_QUERY = `([^`]*)`/)[1];
  assert.match(q, /^find withsource=TableName where /);
  assert.match(q, /project TimeGenerated:datetime, _ResourceId:string, _BilledSize:real/);
  assert.doesNotMatch(q, /union\b/);
});
