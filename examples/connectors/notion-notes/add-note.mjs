// Adds one paragraph to the end of a Notion page, using `@capgate/sdk`.
// In standalone projects installed via npm, import from "@capgate/sdk".
import { conflict, noEffect, succeeded, uncertain } from "../../../packages/sdk/src/index.mjs";

const ORIGIN = "https://api.notion.com";
const NO_EFFECT_STATUSES = new Set([400, 401, 403, 404, 429]);
// 100 blocks each. A longer page leaves the result uncertain.
const MAX_LOOKUP_PAGES = 50;

function callNotion({ fields, credentials, http }, method, query, body) {
  return http.requestJson({
    origin: ORIGIN,
    method,
    path: `/v1/blocks/${encodeURIComponent(fields.page)}/children${query}`,
    headers: {
      Authorization: `Bearer ${credentials.notion}`,
      "Notion-Version": "2026-03-11",
    },
    body,
  });
}

function keyLine(key) {
  return `Capgate request: ${key}`;
}

function textOf(block) {
  const parts = block?.paragraph?.rich_text;
  return Array.isArray(parts) ? parts.map((p) => p?.plain_text ?? "").join("") : "";
}

export const addNote = {
  async send(ctx) {
    const content = `${ctx.fields.note}\n\n${keyLine(ctx.key)}`;
    const paragraph = { rich_text: [{ type: "text", text: { content } }] };
    const res = await callNotion(ctx, "PATCH", "", {
      children: [{ object: "block", type: "paragraph", paragraph }],
    });
    if (NO_EFFECT_STATUSES.has(res.status)) {
      return noEffect(`Notion refused with HTTP ${res.status}`);
    }
    if (res.status !== 200 || res.json?.results?.[0]?.type !== "paragraph") {
      return uncertain(`Notion answered HTTP ${res.status} without confirming the note`);
    }
    return succeeded({ page: ctx.fields.page });
  },

  async find(ctx) {
    const matches = [];
    let query = "?page_size=100";
    for (let page = 0; page < MAX_LOOKUP_PAGES && query; page += 1) {
      const res = await callNotion(ctx, "GET", query);
      if (res.status !== 200 || !Array.isArray(res.json?.results)) {
        return uncertain(`lookup failed with HTTP ${res.status}`);
      }
      matches.push(...res.json.results.map(textOf).filter((t) => t.includes(keyLine(ctx.key))));
      const next = res.json.has_more ? res.json.next_cursor : null;
      query = next ? `?page_size=100&start_cursor=${encodeURIComponent(next)}` : null;
    }
    if (query) {
      return uncertain("the page is too long to search");
    }
    if (matches.length === 0) {
      return uncertain("no note made by this request");
    }
    if (matches.length > 1 || matches[0] !== `${ctx.fields.note}\n\n${keyLine(ctx.key)}`) {
      return conflict("the note does not match the signed request");
    }
    return succeeded({ page: ctx.fields.page });
  },
};
