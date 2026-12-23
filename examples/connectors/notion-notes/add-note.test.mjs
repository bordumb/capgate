import test from "node:test";
import assert from "node:assert/strict";
import { addNote } from "./add-note.mjs";

const key = "ab".repeat(32);
const note = "Ship the new price list on Monday.";

function block(text) {
  return { type: "paragraph", paragraph: { rich_text: [{ plain_text: text }] } };
}

/** Look the note up on a page whose blocks arrive in the given batches. */
async function findIn(batches) {
  const asked = [];
  const http = {
    async requestJson({ method, path }) {
      assert.equal(method, "GET");
      asked.push(path);
      const index = Number(new URL(path, "https://x.test").searchParams.get("start_cursor") ?? 0);
      const more = index + 1 < batches.length;
      return {
        status: 200,
        json: { results: batches[index], has_more: more, next_cursor: more ? String(index + 1) : null },
      };
    },
  };
  const ctx = { fields: { page: "p1", note }, key, credentials: { notion: "test" }, http };
  return { outcome: await addNote.find(ctx), asked };
}

test("finds the note at the end of a long page", async () => {
  const ours = block(`${note}\n\nCapgate request: ${key}`);
  const { outcome, asked } = await findIn([[block("a")], [block("b")], [ours]]);
  assert.equal(outcome.status, "succeeded");
  assert.equal(asked.length, 3);
});

test("two copies on different batches are a conflict", async () => {
  const ours = block(`${note}\n\nCapgate request: ${key}`);
  assert.equal((await findIn([[ours], [ours]])).outcome.status, "conflict");
});

test("a page too long to search stays uncertain", async () => {
  const { outcome, asked } = await findIn(Array.from({ length: 60 }, () => [block("a")]));
  assert.equal(outcome.status, "uncertain");
  assert.equal(asked.length, 50);
});
