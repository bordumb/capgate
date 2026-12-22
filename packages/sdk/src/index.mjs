/**
 * @capgate/sdk — Zero-dependency JavaScript SDK for Capgate subprocess connectors.
 *
 * Implements the public `capgate-connector-sdk/v1` newline-delimited JSON stdin/stdout protocol
 * specified in Capgate Spec 0034 §4.2.
 */

import https from "node:https";
import { URL } from "node:url";

export const SDK_PROTOCOL_V1 = "capgate-connector-sdk/v1";
const MAX_STDIN_BYTES = 1024 * 1024;
const MAX_HTTP_REPLY_BYTES = 1024 * 1024;

export function succeeded(data = {}) {
  return { status: "succeeded", data };
}

export function noEffect(reason = "refused without effect") {
  return { status: "no_effect", reason: String(reason) };
}

export function uncertain(reason = "uncertain outcome") {
  return { status: "uncertain", reason: String(reason) };
}

export function conflict(reason = "provider conflict") {
  return { status: "conflict", reason: String(reason) };
}

/**
 * Create an HTTPS JSON client bound to an origin (automatically routing through
 * `req.test_transport` during local `capgate connector test` runs).
 */
export function createHttpClient(testTransport, defaultTimeoutMs = 15000) {
  return {
    requestJson({ origin, method, path, headers = {}, body = undefined, caPem = undefined, timeoutMs = defaultTimeoutMs }) {
      const effectiveOrigin = testTransport?.origin || origin;
      const effectiveCa = testTransport?.ca_pem || caPem;
      if (
        typeof path !== "string" ||
        !path.startsWith("/") ||
        path.startsWith("//") ||
        /[\x00-\x20\x7f\\]/.test(path)
      ) {
        return Promise.reject(new Error("request path must be a safe origin-relative path starting with '/'"));
      }
      let baseUrl;
      let targetUrl;
      try {
        baseUrl = new URL(effectiveOrigin);
        targetUrl = new URL(path, baseUrl);
      } catch {
        return Promise.reject(new Error("invalid origin or request path"));
      }
      if (baseUrl.protocol !== "https:" || targetUrl.protocol !== "https:" || targetUrl.origin !== baseUrl.origin) {
        return Promise.reject(new Error("HTTPS origin mismatch or disallowed protocol"));
      }
      const payload =
        body === undefined
          ? undefined
          : typeof body === "string"
            ? Buffer.from(body, "utf8")
            : Buffer.from(JSON.stringify(body), "utf8");
      const reqHeaders = { ...headers };
      if (payload !== undefined && !Object.keys(reqHeaders).some((k) => k.toLowerCase() === "content-type")) {
        reqHeaders["Content-Type"] = "application/json";
      }
      if (payload !== undefined) {
        reqHeaders["Content-Length"] = String(payload.length);
      }

      return new Promise((resolve, reject) => {
        const req = https.request(
          targetUrl,
          {
            method,
            headers: reqHeaders,
            ca: effectiveCa,
            timeout: timeoutMs,
          },
          (res) => {
            if (res.statusCode >= 300 && res.statusCode <= 399) {
              res.resume();
              reject(new Error(`refused HTTP redirect ${res.statusCode}`));
              return;
            }
            const chunks = [];
            let total = 0;
            res.on("data", (chunk) => {
              total += chunk.length;
              if (total > MAX_HTTP_REPLY_BYTES) {
                req.destroy(new Error("HTTP reply exceeded max size"));
                return;
              }
              chunks.push(chunk);
            });
            res.on("end", () => {
              const raw = Buffer.concat(chunks).toString("utf8");
              let json = null;
              if (raw.length > 0) {
                try {
                  json = JSON.parse(raw);
                } catch {
                  reject(new Error("malformed JSON reply"));
                  return;
                }
              }
              resolve({ status: res.statusCode ?? 0, json, raw });
            });
          },
        );
        req.on("timeout", () => {
          req.destroy(new Error("HTTP request timed out"));
        });
        req.on("error", reject);
        if (payload !== undefined) {
          req.write(payload);
        }
        req.end();
      });
    },
  };
}

/**
 * Pure dispatcher for unit testing or custom transports without touching process.stdin/stdout.
 */
export async function dispatchRequest(handlers, req) {
  if (!req || typeof req !== "object" || req.protocol !== SDK_PROTOCOL_V1) {
    return uncertain("unsupported SDK protocol version");
  }
  const opHandlers = handlers?.[req.operation];
  if (!opHandlers || typeof opHandlers !== "object") {
    return uncertain(`unknown operation '${req.operation}'`);
  }
  const fn = req.action === "send" ? opHandlers.send : req.action === "find" ? opHandlers.find : null;
  if (typeof fn !== "function") {
    return uncertain(`missing '${req.action}' handler for '${req.operation}'`);
  }
  const ctx = {
    operation: req.operation,
    resource: req.resource,
    fields: Object.freeze({ ...(req.fields || {}) }),
    key: req.key,
    credentials: Object.freeze({ ...(req.credentials || {}) }),
    timeoutMs: typeof req.timeout_ms === "number" ? req.timeout_ms : 15000,
    http: createHttpClient(req.test_transport || null, req.timeout_ms || 15000),
  };
  try {
    const out = await fn(ctx);
    return normalizeOutcome(req.action, out);
  } catch (err) {
    return uncertain(err instanceof Error ? err.message : "handler threw");
  }
}

function normalizeOutcome(action, out) {
  if (!out || typeof out !== "object" || typeof out.status !== "string") {
    return uncertain("handler returned invalid outcome");
  }
  if (action === "send") {
    if (out.status === "succeeded") {
      return succeeded(out.data ?? {});
    }
    if (out.status === "no_effect") {
      return noEffect(out.reason ?? "refused without effect");
    }
    return uncertain(out.reason ?? "uncertain");
  }
  if (out.status === "succeeded") {
    return succeeded(out.data ?? {});
  }
  if (out.status === "conflict") {
    return conflict(out.reason ?? "provider conflict");
  }
  // Absence in `find` must NEVER release budget.
  return uncertain(out.reason ?? "not found");
}

function readBoundedStdin() {
  return new Promise((resolve, reject) => {
    const chunks = [];
    let total = 0;
    process.stdin.on("data", (chunk) => {
      total += chunk.length;
      if (total > MAX_STDIN_BYTES) {
        reject(new Error("stdin request exceeded limit"));
        return;
      }
      chunks.push(chunk);
    });
    process.stdin.on("end", () => resolve(Buffer.concat(chunks).toString("utf8")));
    process.stdin.on("error", reject);
  });
}

/**
 * Entrypoint for a Capgate subprocess connector (`Spec 0034 §4.2`).
 * Reads one request from stdin, runs the matching `send` or `find` handler, and writes exactly
 * one JSON line to stdout.
 */
export function connector(handlers) {
  let replied = false;
  const writeOnce = (obj) => {
    if (replied) {
      return;
    }
    replied = true;
    process.stdout.write(`${JSON.stringify(obj)}\n`);
  };
  readBoundedStdin()
    .then(async (raw) => {
      const line = raw.trim();
      const req = JSON.parse(line);
      const reply = await dispatchRequest(handlers, req);
      writeOnce(reply);
    })
    .catch((err) => {
      writeOnce(uncertain(err instanceof Error ? err.message : "connector failed"));
    });
}
