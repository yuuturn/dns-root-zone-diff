import assert from "node:assert/strict";
import test from "node:test";

import worker from "../src/index.js";

class FakeBucket {
  constructor(entries) {
    this.entries = entries;
  }

  async get(key) {
    if (!(key in this.entries)) return null;
    const value = this.entries[key];
    const text = typeof value === "string" ? value : JSON.stringify(value);
    return { text: async () => text };
  }
}

const fakeAssets = {
  async fetch(request) {
    const url = new URL(request.url);
    if (url.pathname === "/index.html") {
      return new Response("<html>index</html>", { status: 200 });
    }
    if (url.pathname === "/assets/app.js") {
      return new Response("console.log('app')", { status: 200 });
    }
    return new Response("not found", { status: 404 });
  },
};

const diffID1 = "20260831T071502Z-2026083100";
const diffID2 = "20260831T091502Z-2026083101";
const diffEntry = {
  id: diffID1,
  detected_at: "2026-08-31T07:15:02.123456Z",
  old_serial: "2026083001",
  new_serial: "2026083100",
  summary: {
    total: 3,
    added: 2,
    removed: 1,
    modified: 0,
    by_category: { delegation: 1, DNSSEC: 2 },
  },
  changes: [
    { kind: "added", category: "delegation", name: "new.", type: "NS" },
    { kind: "added", category: "DNSSEC", name: "new.", type: "DS" },
    { kind: "removed", category: "DNSSEC", name: "old.", type: "DS" },
  ],
};

const indexHeaders = [
  {
    id: diffID2,
    detected_at: "2026-08-31T09:15:02.5Z",
    old_serial: "2026083100",
    new_serial: "2026083101",
    summary: {
      total: 1,
      added: 1,
      removed: 0,
      modified: 0,
      by_category: { glue: 1 },
    },
  },
  {
    id: diffID1,
    detected_at: "2026-08-31T07:15:02.123456Z",
    old_serial: "2026083001",
    new_serial: "2026083100",
    summary: diffEntry.summary,
  },
];

const tldHistoryIndex = {
  version: 1,
  last_diff_id: diffID2,
  diff_count: 2,
  tlds: {
    com: [
      {
        id: diffID1,
        detected_at: "2026-08-31T07:15:02.123456Z",
        old_serial: "2026083001",
        new_serial: "2026083100",
        summary: {
          total: 1,
          added: 0,
          removed: 0,
          modified: 1,
          by_category: { delegation: 1 },
        },
        changes: [
          { kind: "modified", category: "delegation", name: "com.", type: "NS" },
        ],
      },
      {
        id: diffID2,
        detected_at: "2026-08-31T09:15:02.5Z",
        old_serial: "2026083100",
        new_serial: "2026083101",
        summary: {
          total: 2,
          added: 2,
          removed: 0,
          modified: 0,
          by_category: { glue: 2 },
        },
        changes: [
          { kind: "added", category: "glue", name: "ns1.com.", type: "A" },
        ],
      },
    ],
    org: [
      {
        id: diffID1,
        detected_at: "2026-08-31T07:15:02.123456Z",
        old_serial: "2026083001",
        new_serial: "2026083100",
        summary: {
          total: 1,
          added: 0,
          removed: 1,
          modified: 0,
          by_category: { DNSSEC: 1 },
        },
        changes: [
          { kind: "removed", category: "DNSSEC", name: "org.", type: "DS" },
        ],
      },
    ],
  },
};

function makeEnv() {
  return {
    DATA: new FakeBucket({
      "data/diffs/.index.json": indexHeaders,
      [`data/diffs/${diffID1}.json`]: diffEntry,
      "data/tld-history/index.json": tldHistoryIndex,
    }),
    ASSETS: fakeAssets,
  };
}

async function get(path, env = makeEnv(), headers = {}) {
  return worker.fetch(new Request(`https://example.test${path}`, { headers }), env);
}

test("GET /api/health returns ok without cache", async () => {
  const resp = await get("/api/health");
  assert.equal(resp.status, 200);
  assert.equal(resp.headers.get("cache-control"), "no-store");
  assert.deepEqual(await resp.json(), { status: "ok" });
});

test("GET /api/diffs sorts descending, paginates, and supports ETag", async () => {
  const resp = await get("/api/diffs?page=1&per_page=1");
  assert.equal(resp.status, 200);
  const body = await resp.json();
  assert.equal(body.total, 2);
  assert.equal(body.page, 1);
  assert.equal(body.per_page, 1);
  assert.equal(body.diffs.length, 1);
  assert.equal(body.diffs[0].id, diffID2);
  assert.equal(body.diffs[0].detected_at, "2026-08-31T09:15:02Z");

  const etag = resp.headers.get("etag");
  assert.ok(etag);
  const cached = await get("/api/diffs?page=1&per_page=1", makeEnv(), {
    "If-None-Match": etag,
  });
  assert.equal(cached.status, 304);
});

test("GET /api/anchors/diffs returns an empty list when the index is missing", async () => {
  const resp = await get("/api/anchors/diffs");
  assert.equal(resp.status, 200);
  const body = await resp.json();
  assert.deepEqual(body.diffs, []);
  assert.equal(body.total, 0);
  assert.equal(resp.headers.get("etag"), 'W/"0"');
});

test("GET /api/diffs/{id} filters category and paginates changes", async () => {
  const resp = await get(
    `/api/diffs/${diffID1}?category=DNSSEC&page=1&per_page=1`,
  );
  assert.equal(resp.status, 200);
  const body = await resp.json();
  assert.equal(body.changes_total, 2);
  assert.equal(body.total_pages, 2);
  assert.equal(body.changes.length, 1);
  assert.equal(body.changes[0].category, "DNSSEC");
  assert.equal(body.summary.total, 3);
});

test("GET /api/diffs/{id} rejects invalid IDs and missing entries", async () => {
  const invalid = await get("/api/diffs/not-an-id");
  assert.equal(invalid.status, 400);
  assert.deepEqual(await invalid.json(), { error: "invalid diff id" });

  const missing = await get("/api/diffs/20260831T071502Z-missing");
  assert.equal(missing.status, 404);
  assert.deepEqual(await missing.json(), { error: "diff not found" });
});

test("GET /api/tld-history returns summaries sorted by last detection", async () => {
  const resp = await get("/api/tld-history?page=1&per_page=20");
  assert.equal(resp.status, 200);
  const body = await resp.json();
  assert.equal(body.total, 2);
  assert.equal(body.tlds[0].tld, "com");
  assert.equal(body.tlds[0].events, 2);
  assert.equal(body.tlds[0].changes, 3);
  assert.deepEqual(body.tlds[0].by_category, { delegation: 1, glue: 2 });
  assert.equal(body.tlds[1].tld, "org");
});

test("GET /api/tld-history/{tld} normalizes TLD, sorts newest first, and paginates", async () => {
  const resp = await get("/api/tld-history/.COM.?page=1&per_page=1");
  assert.equal(resp.status, 200);
  const body = await resp.json();
  assert.equal(body.tld, "com");
  assert.equal(body.total, 2);
  assert.equal(body.events.length, 1);
  assert.equal(body.events[0].id, diffID2);
  assert.equal(body.stats.events, 2);
  assert.equal(body.stats.changes, 3);
  assert.equal(body.stats.first_detected_at, "2026-08-31T07:15:02Z");
  assert.equal(body.stats.last_detected_at, "2026-08-31T09:15:02Z");

  const invalid = await get("/api/tld-history/bad.tld");
  assert.equal(invalid.status, 400);
});

test("unknown API paths return 404 JSON and static paths fall back to index.html", async () => {
  const unknownAPI = await get("/api/nope");
  assert.equal(unknownAPI.status, 404);
  assert.deepEqual(await unknownAPI.json(), { error: "not found" });

  const asset = await get("/assets/app.js");
  assert.equal(asset.status, 200);
  assert.equal(await asset.text(), "console.log('app')");

  const spa = await get("/diffs/20260831T071502Z-2026083100");
  assert.equal(spa.status, 200);
  assert.equal(await spa.text(), "<html>index</html>");
});
