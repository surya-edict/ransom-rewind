"use strict";

const assert = require("node:assert/strict");
const { readFileSync } = require("node:fs");
const path = require("node:path");
const { test } = require("node:test");
const vm = require("node:vm");

const statusDir = path.join(__dirname, "..", "status");
const html = readFileSync(path.join(statusDir, "index.html"), "utf8");
const script = readFileSync(path.join(statusDir, "status.js"), "utf8");

function reply(record) {
  return { ok: true, json: async () => ({ bucket: "watched", record }) };
}

function record(runId, passed = true) {
  return {
    bucket: "watched", passed, run_id: runId, started_at: "2026-12-28T02:00:00Z",
    rto_seconds: 1.5, rpo_seconds: 42, sample_size: 2, total_objects: 2,
    verified_count: passed ? 2 : 1, mismatch_count: passed ? 0 : 1,
    missing_count: 0, error_count: 0,
  };
}

async function loadPage(initialFetch) {
  const elements = Object.fromEntries(
    [...html.matchAll(/id="([^"]+)"/g)].map(([, id]) => [id, {
      hidden: id === "details", textContent: "", className: "",
    }])
  );
  let nextFetch = initialFetch;
  let tick;
  vm.runInNewContext(script, {
    document: { getElementById: (id) => {
      assert.ok(elements[id], "Missing element " + id);
      return elements[id];
    } },
    fetch: async (url, options) => {
      assert.equal(url, "api/latest");
      assert.equal(options.cache, "no-store");
      return nextFetch();
    },
    setInterval: (callback, delay) => {
      assert.equal(delay, 60000);
      tick = callback;
    },
  });
  await new Promise(setImmediate);
  assert.equal(typeof tick, "function");
  return {
    elements,
    async refresh(fetchNext) {
      nextFetch = fetchNext;
      await tick();
    },
  };
}

for (const [name, failure, error] of [
  ["network error", async () => { throw new Error("offline"); }, "offline"],
  ["HTTP error", async () => ({
    ok: false, status: 502, json: async () => ({ error: "unavailable" }),
  }), "unavailable"],
  ["invalid JSON", async () => ({
    ok: true, json: async () => { throw new SyntaxError("invalid JSON"); },
  }), "invalid JSON"],
]) {
  test("hides stale details after " + name + " and restores fresh data", async () => {
    const page = await loadPage(() => reply(record("old")));
    const { details, summary, result, run } = page.elements;
    assert.equal(details.hidden, false);
    assert.equal(result.textContent, "Passed");
    assert.equal(run.textContent, "old");

    await page.refresh(failure);
    assert.equal(details.hidden, true);
    assert.equal(summary.textContent, "Could not load the latest run: " + error);

    await page.refresh(() => reply(record("new", false)));
    assert.equal(details.hidden, false);
    assert.equal(summary.textContent, "");
    assert.equal(result.textContent, "Failed");
    assert.equal(result.className, "failed");
    assert.equal(run.textContent, "new");
  });
}

test("no recorded run hides details after a successful refresh", async () => {
  const page = await loadPage(() => reply(record("old")));
  await page.refresh(() => reply(null));
  assert.equal(page.elements.details.hidden, true);
  assert.equal(page.elements.summary.textContent, "No verification run recorded yet for watched.");
});

test("initial load failure keeps details hidden", async () => {
  const page = await loadPage(async () => { throw new Error("offline"); });
  assert.equal(page.elements.details.hidden, true);
  assert.equal(page.elements.summary.textContent, "Could not load the latest run: offline");
});

// The mocked API can finish requests in either order without real-time sleeps.
function deferred() {
  let resolve, reject;
  const promise = new Promise((res, rej) => { resolve = res; reject = rej; });
  return { promise, resolve, reject };
}

test("an older successful response cannot erase the latest refresh error", async () => {
  const page = await loadPage(() => reply(record("initial")));
  const oldResponse = deferred();
  const oldRefresh = page.refresh(() => oldResponse.promise);
  await page.refresh(async () => { throw new Error("offline"); });
  oldResponse.resolve(reply(record("old")));
  await oldRefresh;
  assert.equal(page.elements.details.hidden, true);
  assert.equal(page.elements.summary.textContent, "Could not load the latest run: offline");
});

test("an older request failure cannot hide the most recent successful refresh", async () => {
  const page = await loadPage(() => reply(record("initial")));
  const oldResponse = deferred();
  const oldRefresh = page.refresh(() => oldResponse.promise);
  await page.refresh(() => reply(record("new", false)));
  oldResponse.reject(new Error("obsolete request"));
  await oldRefresh;
  assert.equal(page.elements.details.hidden, false);
  assert.equal(page.elements.summary.textContent, "");
  assert.equal(page.elements.result.textContent, "Failed");
  assert.equal(page.elements.run.textContent, "new");
});

test("an older successful response cannot replace a newer successful response", async () => {
  const page = await loadPage(() => reply(record("initial")));
  const oldResponse = deferred();
  const oldRefresh = page.refresh(() => oldResponse.promise);
  await page.refresh(() => reply(record("new", false)));
  oldResponse.resolve(reply(record("old")));
  await oldRefresh;
  assert.equal(page.elements.details.hidden, false);
  assert.equal(page.elements.result.textContent, "Failed");
  assert.equal(page.elements.run.textContent, "new");
});

test("a delayed older JSON decode also cannot replace newer data", async () => {
  const page = await loadPage(() => reply(record("initial")));
  const oldJson = deferred();
  const jsonStarted = deferred();
  const oldRefresh = page.refresh(() => ({
    ok: true,
    json: async () => {
      jsonStarted.resolve();
      return oldJson.promise;
    },
  }));
  await jsonStarted.promise;
  await page.refresh(() => reply(record("new", false)));
  oldJson.resolve({ bucket: "watched", record: record("old") });
  await oldRefresh;
  assert.equal(page.elements.run.textContent, "new");
  assert.equal(page.elements.result.textContent, "Failed");
});

for (const passed of [false, true]) {
  test("zero sampled objects are inconclusive even if legacy passed is " + passed, async () => {
    const page = await loadPage(() => reply({
      ...record("empty", passed),
      sample_size: 0, total_objects: 0, verified_count: 0,
      mismatch_count: 0, missing_count: 0, error_count: 0, rpo_seconds: null,
    }));
    assert.equal(page.elements.details.hidden, false);
    assert.equal(page.elements.result.textContent, "No sample");
    assert.equal(page.elements.result.className, "muted");
    assert.equal(page.elements.summary.textContent, "No objects were sampled in this run.");
    assert.equal(page.elements.sample.textContent, "0 of 0 objects");
    assert.equal(page.elements.rpo.textContent, "unknown");

    await page.refresh(() => reply(record("new")));
    assert.equal(page.elements.result.textContent, "Passed");
    assert.equal(page.elements.result.className, "passed");
    assert.equal(page.elements.summary.textContent, "");
  });
}

test("metric labels describe observed sample measurements while reading legacy API fields", async () => {
  assert.match(html, /Sample verification duration<\/th>/);
  assert.match(html, /Age of newest verified sample<\/th>/);
  assert.doesNotMatch(html, /\bRTO\b|\bRPO\b/);
  const page = await loadPage(() => reply(record("latest")));
  assert.equal(page.elements.rto.textContent, "1.50 s");
  assert.equal(page.elements.rpo.textContent, "42.00 s");
});

test("new measurement fields take precedence over backward-compatible aliases", async () => {
  const page = await loadPage(() => reply({
    ...record("latest"),
    sample_duration_seconds: 2.5,
    newest_verified_sample_age_seconds: null,
  }));
  assert.equal(page.elements.rto.textContent, "2.50 s");
  assert.equal(page.elements.rpo.textContent, "unknown");
});
