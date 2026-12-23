import test from "node:test";
import assert from "node:assert/strict";
import {
  SDK_PROTOCOL_V1,
  conflict,
  createHttpClient,
  dispatchRequest,
  noEffect,
  succeeded,
  uncertain,
} from "../src/index.mjs";

test("dispatchRequest handles send outcomes and converts thrown errors to uncertain", async () => {
  const handlers = {
    ping: {
      async send({ fields, key }) {
        if (fields.mode === "ok") return succeeded({ key, target: fields.target });
        if (fields.mode === "refuse") return noEffect("409 conflict");
        throw new Error("boom");
      },
      async find({ fields }) {
        if (fields.mode === "conflict") return conflict("mismatch");
        if (fields.mode === "no_effect") return noEffect("cannot release from find");
        return uncertain("missing");
      },
    },
  };

  const ok = await dispatchRequest(handlers, {
    protocol: SDK_PROTOCOL_V1,
    action: "send",
    operation: "ping",
    resource: "demo/a",
    key: "aa".repeat(32),
    fields: { mode: "ok", target: "a" },
    credentials: {},
  });
  assert.equal(ok.status, "succeeded");
  assert.equal(ok.data.target, "a");

  const refused = await dispatchRequest(handlers, {
    protocol: SDK_PROTOCOL_V1,
    action: "send",
    operation: "ping",
    resource: "demo/a",
    key: "bb".repeat(32),
    fields: { mode: "refuse", target: "a" },
    credentials: {},
  });
  assert.equal(refused.status, "no_effect");

  const crashed = await dispatchRequest(handlers, {
    protocol: SDK_PROTOCOL_V1,
    action: "send",
    operation: "ping",
    resource: "demo/a",
    key: "cc".repeat(32),
    fields: { mode: "throw", target: "a" },
    credentials: {},
  });
  assert.equal(crashed.status, "uncertain");

  // Absence / no_effect in `find` is always coerced to `uncertain`.
  const findNoEffect = await dispatchRequest(handlers, {
    protocol: SDK_PROTOCOL_V1,
    action: "find",
    operation: "ping",
    resource: "demo/a",
    key: "dd".repeat(32),
    fields: { mode: "no_effect", target: "a" },
    credentials: {},
  });
  assert.equal(findNoEffect.status, "uncertain");

  const findConflict = await dispatchRequest(handlers, {
    protocol: SDK_PROTOCOL_V1,
    action: "find",
    operation: "ping",
    resource: "demo/a",
    key: "ee".repeat(32),
    fields: { mode: "conflict", target: "a" },
    credentials: {},
  });
  assert.equal(findConflict.status, "conflict");
});

test("dispatchRequest fails closed on unknown protocol or operation", async () => {
  const badProto = await dispatchRequest({}, { protocol: "wrong/v0", action: "send", operation: "x" });
  assert.equal(badProto.status, "uncertain");

  const badOp = await dispatchRequest({}, { protocol: SDK_PROTOCOL_V1, action: "send", operation: "missing" });
  assert.equal(badOp.status, "uncertain");
});

test("createHttpClient rejects protocol-relative, absolute URL, backslash, and CRLF paths", async () => {
  const http = createHttpClient(null, 500);
  const badPaths = [
    "//evil.example/steal",
    "https://evil.example/steal",
    "http://evil.example/steal",
    "/\\evil.example/steal",
    "relative/path",
    "/ok\r\nX-Evil: 1",
  ];
  for (const badPath of badPaths) {
    const req = { origin: "https://api.example.com", method: "GET", path: badPath };
    for (const send of [http.request, http.requestJson]) {
      await assert.rejects(
        send(req),
        /safe origin-relative path|origin mismatch/,
        `expected rejection for path ${JSON.stringify(badPath)}`,
      );
    }
  }
});
