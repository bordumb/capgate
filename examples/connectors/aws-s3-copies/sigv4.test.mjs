// Checks the signer against the worked examples AWS publishes for Signature Version 4:
// https://docs.aws.amazon.com/AmazonS3/latest/API/sig-v4-header-based-auth.html
// The keys below are AWS's documentation examples, not real credentials.

import test from "node:test";
import assert from "node:assert/strict";
import { signS3Request } from "./sigv4.mjs";

const published = {
  method: "GET",
  host: "examplebucket.s3.amazonaws.com",
  region: "us-east-1",
  accessKeyId: "AKIAIOSFODNN7EXAMPLE",
  secretAccessKey: "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY",
  now: new Date("2013-05-24T00:00:00Z"),
};

function signatureOf(request) {
  return signS3Request({ ...published, ...request }).Authorization.split("Signature=")[1];
}

test("signs a request with an extra header", () => {
  assert.equal(
    signatureOf({ path: "/test.txt", headers: { Range: "bytes=0-9" } }),
    "f0e8bdb87c964420e857bd35b5d6ed310bd44f0170aba48dd91039c6036bdb41",
  );
});

test("signs a request for a subresource", () => {
  assert.equal(
    signatureOf({ path: "/", query: "lifecycle=" }),
    "fea454ca298b7da1c68078a5d1bdbfbbe0d65c699e0f91ac7a200a0136783543",
  );
});
