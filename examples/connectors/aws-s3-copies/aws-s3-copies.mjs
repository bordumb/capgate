// Copies one S3 object to a new name in the same bucket, using `@capgate/sdk`.
// In standalone projects installed via npm, import from "@capgate/sdk".
import {
  conflict,
  connector,
  noEffect,
  succeeded,
  uncertain,
} from "../../../packages/sdk/src/index.mjs";
import { signS3Request } from "./sigv4.mjs";

// 409 and 412 mean a file already has that name, or another request is creating it.
const NO_EFFECT_STATUSES = new Set([400, 403, 404, 409, 412]);

async function callS3({ fields, credentials, http }, { method, query = "", headers = {} }) {
  const host = `${fields.bucket}.s3.${fields.region}.amazonaws.com`;
  const path = `/${encodeURIComponent(fields.to)}/${encodeURIComponent(fields.file)}`;
  const signedHeaders = signS3Request({
    method,
    host,
    path,
    query,
    headers,
    region: fields.region,
    accessKeyId: credentials.aws_access_key_id,
    secretAccessKey: credentials.aws_secret_access_key,
    now: new Date(),
  });
  return http.request({
    origin: `https://${host}`,
    method,
    path: query ? `${path}?${query}` : path,
    headers: signedHeaders,
  });
}

function sourceOf(fields) {
  return `${fields.from}/${fields.file}`;
}

function readTags(xml) {
  const tags = [];
  for (const [, tag] of xml.matchAll(/<Tag>([\s\S]*?)<\/Tag>/g)) {
    const name = /<Key>([^<]*)<\/Key>/.exec(tag)?.[1];
    const value = /<Value>([^<]*)<\/Value>/.exec(tag)?.[1];
    tags.push({ name, value });
  }
  return tags;
}

connector({
  copy_file: {
    async send(ctx) {
      const { fields, key } = ctx;
      const source = `${fields.bucket}/${sourceOf(fields)}`;
      const tags = new URLSearchParams({ capgate: key, "capgate-source": sourceOf(fields) });
      const res = await callS3(ctx, {
        method: "PUT",
        headers: {
          "If-None-Match": "*",
          "x-amz-copy-source": source.split("/").map(encodeURIComponent).join("/"),
          "x-amz-tagging": tags.toString(),
          "x-amz-tagging-directive": "REPLACE",
        },
      });
      if (NO_EFFECT_STATUSES.has(res.status)) {
        return noEffect(`S3 refused with HTTP ${res.status}`);
      }
      // S3 can start a "200 OK" reply and then report a failed copy inside it.
      if (res.status !== 200 || !res.text.includes("<CopyObjectResult")) {
        return uncertain(`S3 answered HTTP ${res.status} without confirming the copy`);
      }
      return succeeded({ copied_to: `${fields.to}/${fields.file}` });
    },

    async find(ctx) {
      const res = await callS3(ctx, { method: "GET", query: "tagging=" });
      if (res.status !== 200) {
        return uncertain(`lookup failed with HTTP ${res.status}`);
      }
      const tags = readTags(res.text);
      if (!tags.some((t) => t.name === "capgate" && t.value === ctx.key)) {
        return uncertain("no copy made by this request");
      }
      const sources = tags.filter((t) => t.name === "capgate-source");
      if (tags.length !== 2 || sources.length !== 1 || sources[0].value !== sourceOf(ctx.fields)) {
        return conflict("the copy does not match the signed request");
      }
      return succeeded({ copied_to: `${ctx.fields.to}/${ctx.fields.file}` });
    },
  },
});
