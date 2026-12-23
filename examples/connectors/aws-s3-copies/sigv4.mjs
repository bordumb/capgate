// AWS Signature Version 4 for S3 requests without a body.

import { createHash, createHmac } from "node:crypto";

const EMPTY_BODY_SHA256 = createHash("sha256").update("").digest("hex");

function hmac(key, text) {
  return createHmac("sha256", key).update(text, "utf8").digest();
}

/**
 * Return the headers to send, including `Authorization`. `path` and `query` must already be
 * percent-encoded, and `query` must be in canonical form (`tagging=` for `?tagging`).
 */
export function signS3Request({ method, host, path, query = "", headers = {}, region, accessKeyId, secretAccessKey, now }) {
  const timestamp = now.toISOString().replace(/[-:]|\.\d{3}/g, "");
  const day = timestamp.slice(0, 8);
  const sent = { ...headers, "x-amz-content-sha256": EMPTY_BODY_SHA256, "x-amz-date": timestamp };

  const signed = Object.entries({ ...sent, host })
    .map(([name, value]) => [name.toLowerCase(), String(value).trim()])
    .sort(([a], [b]) => (a < b ? -1 : 1));
  const signedNames = signed.map(([name]) => name).join(";");
  const canonicalHeaders = signed.map(([name, value]) => `${name}:${value}\n`).join("");
  const canonicalRequest = [method, path, query, canonicalHeaders, signedNames, EMPTY_BODY_SHA256].join("\n");

  const scope = `${day}/${region}/s3/aws4_request`;
  const requestHash = createHash("sha256").update(canonicalRequest).digest("hex");
  const toSign = ["AWS4-HMAC-SHA256", timestamp, scope, requestHash].join("\n");
  const signingKey = [day, region, "s3", "aws4_request"].reduce(hmac, `AWS4${secretAccessKey}`);
  const signature = createHmac("sha256", signingKey).update(toSign).digest("hex");

  return {
    ...sent,
    Authorization: `AWS4-HMAC-SHA256 Credential=${accessKeyId}/${scope},SignedHeaders=${signedNames},Signature=${signature}`,
  };
}
