// Cloudflare Workers 予備系の API ハンドラ。
//
// VPS 上の internal/web/server.go と同じ /api/* レスポンスを、rclone で R2 に
// ミラーされたデータ (data/...) から返す。フロントエンドは既存のビルド成果物を
// Static Assets としてそのまま配信する。

const DEFAULT_PER_PAGE = 20;
const MAX_PER_PAGE = 100;
const DEFAULT_DETAIL_PER_PAGE = 100;
const MAX_PAGE = 1_000_000;
const ID_PATTERN = /^[0-9]{8}T[0-9]{6}Z-[0-9A-Za-z-]+$/;
const TLD_PATTERN = /^[a-z0-9-]{1,63}$/;

const DIFF_SOURCES = [
  { listPath: "/api/diffs", detailPrefix: "/api/diffs/", dir: "diffs" },
  { listPath: "/api/anchors/diffs", detailPrefix: "/api/anchors/diffs/", dir: "anchor-diffs" },
  { listPath: "/api/tlds/diffs", detailPrefix: "/api/tlds/diffs/", dir: "tld-diffs" },
];

export default {
  async fetch(request, env) {
    return handleRequest(request, env);
  },
};

export async function handleRequest(request, env) {
  const url = new URL(request.url);
  const path = url.pathname;

  if (path.startsWith("/api/") && request.method !== "GET") {
    return jsonResponse({ error: "method not allowed" }, 405);
  }

  if (path === "/api/health") {
    return jsonResponse({ status: "ok" }, 200, { "Cache-Control": "no-store" });
  }

  for (const src of DIFF_SOURCES) {
    if (path === src.listPath || path === src.listPath + "/") {
      return handleList(request, env, src.dir);
    }
    if (path.startsWith(src.detailPrefix)) {
      const raw = path.slice(src.detailPrefix.length);
      if (!raw || raw.includes("/")) {
        return jsonResponse({ error: "not found" }, 404);
      }
      let id;
      try {
        id = decodeURIComponent(raw);
      } catch {
        return jsonResponse({ error: "invalid diff id" }, 400);
      }
      return handleDetail(request, env, src.dir, id);
    }
  }

  if (path === "/api/tld-history" || path === "/api/tld-history/") {
    return handleTLDHistoryList(request, env);
  }
  if (path.startsWith("/api/tld-history/")) {
    const raw = path.slice("/api/tld-history/".length);
    if (!raw || raw.includes("/")) {
      return jsonResponse({ error: "not found" }, 404);
    }
    let tld;
    try {
      tld = decodeURIComponent(raw);
    } catch {
      return jsonResponse({ error: "invalid tld" }, 400);
    }
    return handleTLDHistoryDetail(request, env, tld);
  }

  if (path.startsWith("/api/")) {
    return jsonResponse({ error: "not found" }, 404);
  }

  return handleStatic(request, env);
}

async function handleList(request, env, dir) {
  let headers;
  try {
    headers = await readJSON(env, `data/${dir}/.index.json`);
  } catch {
    return jsonResponse({ error: "failed to list diffs" }, 500);
  }
  // 履歴がまだ 0 件のディレクトリは R2 に存在しない (空ディレクトリは保存されない)。
  // VPS 版の History.List と同様に、インデックスが無い場合は空一覧として扱う。
  if (headers === null) {
    headers = [];
  }
  if (!Array.isArray(headers)) {
    return jsonResponse({ error: "failed to list diffs" }, 500);
  }

  const sorted = [...headers].sort((a, b) =>
    a.id < b.id ? 1 : a.id > b.id ? -1 : 0,
  );
  const etag = await listETag(sorted);
  const responseHeaders = {
    ETag: etag,
    "Cache-Control": "public, max-age=10, must-revalidate",
  };
  if (request.headers.get("If-None-Match") === etag) {
    return new Response(null, { status: 304, headers: responseHeaders });
  }

  const url = new URL(request.url);
  const page = clampPage(positiveIntParam(url.searchParams.get("page"), 1));
  const perPage = clampPerPage(
    positiveIntParam(url.searchParams.get("per_page"), DEFAULT_PER_PAGE),
  );
  const start = Math.min((page - 1) * perPage, sorted.length);
  const end = Math.min(start + perPage, sorted.length);

  const diffs = sorted.slice(start, end).map((entry) => ({
    id: entry.id,
    detected_at: formatGoTime(entry.detected_at),
    old_serial: entry.old_serial ?? "",
    new_serial: entry.new_serial ?? "",
    summary: normalizeSummary(entry.summary),
  }));

  return jsonResponse(
    { diffs, total: sorted.length, page, per_page: perPage },
    200,
    responseHeaders,
  );
}

async function handleDetail(request, env, dir, id) {
  if (!ID_PATTERN.test(id)) {
    return jsonResponse({ error: "invalid diff id" }, 400);
  }

  let entry;
  try {
    entry = await readJSON(env, `data/${dir}/${id}.json`);
  } catch {
    return jsonResponse({ error: "failed to read diff" }, 500);
  }
  if (entry === null) {
    return jsonResponse({ error: "diff not found" }, 404);
  }

  const url = new URL(request.url);
  const category = url.searchParams.get("category") ?? "";
  const paged =
    url.searchParams.has("page") || url.searchParams.has("per_page");
  let page = 1;
  let perPage = 0;
  if (paged) {
    page = clampPage(positiveIntParam(url.searchParams.get("page"), 1));
    perPage = clampPerPage(
      positiveIntParam(
        url.searchParams.get("per_page"),
        DEFAULT_DETAIL_PER_PAGE,
      ),
    );
  }

  const etag = await weakETag(`${id}|${category}|${page}|${perPage}`);
  const responseHeaders = {
    ETag: etag,
    "Cache-Control": "public, max-age=60, must-revalidate",
  };
  if (request.headers.get("If-None-Match") === etag) {
    return new Response(null, { status: 304, headers: responseHeaders });
  }

  let changes = Array.isArray(entry.changes) ? entry.changes : [];
  if (category !== "") {
    changes = changes.filter((c) => c.category === category);
  }
  const base = {
    id: entry.id ?? id,
    detected_at: entry.detected_at,
    old_serial: entry.old_serial ?? "",
    new_serial: entry.new_serial ?? "",
    summary: normalizeSummary(entry.summary),
  };

  if (!paged) {
    return jsonResponse({ ...base, changes }, 200, responseHeaders);
  }

  const start = Math.min((page - 1) * perPage, changes.length);
  const end = Math.min(start + perPage, changes.length);
  const totalPages =
    changes.length > 0 ? Math.ceil(changes.length / perPage) : 0;

  return jsonResponse(
    {
      ...base,
      changes: changes.slice(start, end),
      changes_total: changes.length,
      page,
      per_page: perPage,
      total_pages: totalPages,
    },
    200,
    responseHeaders,
  );
}

async function loadTLDHistoryIndex(env) {
  const index = await readJSON(env, "data/tld-history/index.json");
  if (
    index === null ||
    typeof index !== "object" ||
    index.tlds === null ||
    typeof index.tlds !== "object"
  ) {
    throw new Error("invalid tld-history index");
  }
  return index;
}

async function handleTLDHistoryList(request, env) {
  let index;
  try {
    index = await loadTLDHistoryIndex(env);
  } catch {
    return jsonResponse({ error: "failed to list TLD history" }, 500);
  }

  const summaries = summarizeTLDs(index.tlds);
  const etag = await tldHistoryListETag(summaries);
  const responseHeaders = {
    ETag: etag,
    "Cache-Control": "public, max-age=10, must-revalidate",
  };
  if (request.headers.get("If-None-Match") === etag) {
    return new Response(null, { status: 304, headers: responseHeaders });
  }

  const url = new URL(request.url);
  const page = clampPage(positiveIntParam(url.searchParams.get("page"), 1));
  const perPage = clampPerPage(
    positiveIntParam(url.searchParams.get("per_page"), DEFAULT_PER_PAGE),
  );
  const start = Math.min((page - 1) * perPage, summaries.length);
  const end = Math.min(start + perPage, summaries.length);

  const tlds = summaries.slice(start, end).map((summary) => ({
    tld: summary.tld,
    first_detected_at: summary.firstDetectedAt,
    last_detected_at: summary.lastDetectedAt,
    events: summary.events,
    changes: summary.changes,
    by_category: summary.byCategory,
  }));

  return jsonResponse(
    { tlds, total: summaries.length, page, per_page: perPage },
    200,
    responseHeaders,
  );
}

async function handleTLDHistoryDetail(request, env, rawTLD) {
  const tld = normalizeTLD(rawTLD);
  if (tld === null) {
    return jsonResponse({ error: "invalid tld" }, 400);
  }

  let index;
  try {
    index = await loadTLDHistoryIndex(env);
  } catch {
    return jsonResponse({ error: "failed to read TLD history" }, 500);
  }

  const rawEvents = Array.isArray(index.tlds[tld]) ? index.tlds[tld] : [];
  const events = [...rawEvents]
    .sort((a, b) => (a.id < b.id ? 1 : a.id > b.id ? -1 : 0))
    .map((event) => ({
      id: event.id,
      detected_at: event.detected_at,
      old_serial: event.old_serial ?? "",
      new_serial: event.new_serial ?? "",
      summary: normalizeSummary(event.summary),
      changes: Array.isArray(event.changes) ? event.changes : [],
    }));

  const url = new URL(request.url);
  const page = clampPage(positiveIntParam(url.searchParams.get("page"), 1));
  const perPage = clampPerPage(
    positiveIntParam(
      url.searchParams.get("per_page"),
      DEFAULT_DETAIL_PER_PAGE,
    ),
  );
  const firstID = events.length > 0 ? events[0].id : "";
  const etag = await weakETag(
    `${tld}|${events.length}|${firstID}|${page}|${perPage}`,
  );
  const responseHeaders = {
    ETag: etag,
    "Cache-Control": "public, max-age=60, must-revalidate",
  };
  if (request.headers.get("If-None-Match") === etag) {
    return new Response(null, { status: 304, headers: responseHeaders });
  }

  const stats = buildTLDHistoryStats(events);
  const start = Math.min((page - 1) * perPage, events.length);
  const end = Math.min(start + perPage, events.length);

  return jsonResponse(
    {
      tld,
      stats,
      events: events.slice(start, end),
      total: events.length,
      page,
      per_page: perPage,
    },
    200,
    responseHeaders,
  );
}

function summarizeTLDs(tlds) {
  const out = [];
  for (const [tld, events] of Object.entries(tlds)) {
    if (!Array.isArray(events) || events.length === 0) continue;
    let changes = 0;
    const byCategory = {};
    let firstMs = null;
    let lastMs = null;
    for (const event of events) {
      const summary = normalizeSummary(event.summary);
      changes += summary.total;
      for (const [category, count] of Object.entries(summary.by_category)) {
        byCategory[category] = (byCategory[category] ?? 0) + count;
      }
      const ms = Date.parse(event.detected_at);
      if (!Number.isNaN(ms)) {
        if (firstMs === null || ms < firstMs) firstMs = ms;
        if (lastMs === null || ms > lastMs) lastMs = ms;
      }
    }
    out.push({
      tld,
      events: events.length,
      changes,
      byCategory,
      firstDetectedAt:
        firstMs === null ? "" : formatGoTime(new Date(firstMs).toISOString()),
      lastDetectedAt:
        lastMs === null ? "" : formatGoTime(new Date(lastMs).toISOString()),
      lastUnix: lastMs === null ? 0 : Math.floor(lastMs / 1000),
      lastMs: lastMs === null ? 0 : lastMs,
    });
  }
  out.sort((a, b) => {
    if (a.lastMs !== b.lastMs) return b.lastMs - a.lastMs;
    return a.tld < b.tld ? -1 : a.tld > b.tld ? 1 : 0;
  });
  return out;
}

function buildTLDHistoryStats(events) {
  let changes = 0;
  const byCategory = {};
  let firstMs = null;
  let lastMs = null;
  for (const event of events) {
    const summary = normalizeSummary(event.summary);
    changes += summary.total;
    for (const [category, count] of Object.entries(summary.by_category)) {
      byCategory[category] = (byCategory[category] ?? 0) + count;
    }
    const ms = Date.parse(event.detected_at);
    if (!Number.isNaN(ms)) {
      if (firstMs === null || ms < firstMs) firstMs = ms;
      if (lastMs === null || ms > lastMs) lastMs = ms;
    }
  }
  return {
    events: events.length,
    changes,
    first_detected_at:
      firstMs === null ? "" : formatGoTime(new Date(firstMs).toISOString()),
    last_detected_at:
      lastMs === null ? "" : formatGoTime(new Date(lastMs).toISOString()),
    by_category: byCategory,
  };
}

function normalizeTLD(raw) {
  const tld = raw.trim().toLowerCase().replace(/^\.+|\.+$/g, "");
  if (!TLD_PATTERN.test(tld)) return null;
  return tld;
}

function normalizeSummary(summary) {
  return {
    total: summary?.total ?? 0,
    added: summary?.added ?? 0,
    removed: summary?.removed ?? 0,
    modified: summary?.modified ?? 0,
    by_category: summary?.by_category ?? {},
  };
}

function formatGoTime(value) {
  if (typeof value !== "string" || value === "") return "";
  const date = new Date(value);
  if (Number.isNaN(date.getTime())) return value;
  return date.toISOString().replace(/\.\d{3}Z$/, "Z");
}

function positiveIntParam(raw, fallback) {
  if (raw === null || raw === "") return fallback;
  const n = Number(raw);
  if (!Number.isInteger(n) || n < 1) return fallback;
  return n;
}

function clampPage(page) {
  return Math.min(page, MAX_PAGE);
}

function clampPerPage(perPage) {
  return Math.min(perPage, MAX_PER_PAGE);
}

async function listETag(entries) {
  if (entries.length === 0) return 'W/"0"';
  return weakETag(
    `${entries.length}|${entries[0].id}|${entries[entries.length - 1].id}`,
  );
}

async function tldHistoryListETag(summaries) {
  let input = `${summaries.length}`;
  for (const summary of summaries) {
    input += `|${summary.tld}:${summary.events}:${summary.changes}:${summary.lastUnix}`;
  }
  return weakETag(input);
}

async function weakETag(input) {
  const digest = await crypto.subtle.digest(
    "SHA-256",
    new TextEncoder().encode(input),
  );
  const bytes = new Uint8Array(digest).slice(0, 8);
  const hex = [...bytes].map((b) => b.toString(16).padStart(2, "0")).join("");
  return `W/"${hex}"`;
}

async function readJSON(env, key) {
  const obj = await env.DATA.get(key);
  if (obj === null || obj === undefined) return null;
  return JSON.parse(await obj.text());
}

async function handleStatic(request, env) {
  if (!env.ASSETS) {
    return new Response("Not Found", { status: 404 });
  }
  let response = await env.ASSETS.fetch(request);
  if (response.status === 404) {
    const url = new URL(request.url);
    url.pathname = "/index.html";
    url.search = "";
    response = await env.ASSETS.fetch(
      new Request(url.toString(), {
        method: request.method === "HEAD" ? "HEAD" : "GET",
        headers: request.headers,
      }),
    );
  }
  return response;
}

function jsonResponse(value, status = 200, headers = {}) {
  return new Response(JSON.stringify(value), {
    status,
    headers: {
      "Content-Type": "application/json",
      ...headers,
    },
  });
}
