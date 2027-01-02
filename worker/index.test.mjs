import assert from "node:assert/strict";
import { test } from "node:test";

import worker from "./index.mjs";

const env = { GITHUB_REPO: "owner/repo", GITHUB_TOKEN: "secret-token" };

test("starts the feed workflow on main", async (t) => {
  const fetch = t.mock.method(globalThis, "fetch", async () => new Response(null, { status: 204 }));

  await worker.scheduled({}, env);

  assert.equal(fetch.mock.callCount(), 1);
  const [url, request] = fetch.mock.calls[0].arguments;
  assert.equal(
    url,
    "https://api.github.com/repos/owner/repo/actions/workflows/update-feed.yml/dispatches",
  );
  assert.equal(request.method, "POST");
  assert.equal(request.headers.Authorization, "Bearer secret-token");
  assert.ok(request.headers["User-Agent"]);
  assert.deepEqual(JSON.parse(request.body), { ref: "main" });
});

test("fails, saying why, when GitHub refuses", async (t) => {
  t.mock.method(
    globalThis,
    "fetch",
    async () => new Response('{"message":"Bad credentials"}', { status: 401 }),
  );

  await assert.rejects(worker.scheduled({}, env), /401.*Bad credentials/);
});
