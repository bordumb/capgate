// Kubernetes restarts & scaling connector using `@capgate/sdk` (Spec 0034 §4.2, §5.1).
// In standalone projects installed via npm, import from "@capgate/sdk".
import {
  conflict,
  connector,
  noEffect,
  succeeded,
  uncertain,
} from "../../../packages/sdk/src/index.mjs";

const ORIGIN = "https://kubernetes.default.svc";
const NO_EFFECT_STATUSES = new Set([404, 409, 422]);

function deploymentPath(fields) {
  const ns = encodeURIComponent(String(fields.namespace));
  const dep = encodeURIComponent(String(fields.deployment));
  return `/apis/apps/v1/namespaces/${ns}/deployments/${dep}`;
}

function authHeaders(credentials, extra = {}) {
  return {
    Authorization: `Bearer ${credentials.cluster}`,
    ...extra,
  };
}

async function fetchDeployment(ctx) {
  return ctx.http.requestJson({
    origin: ORIGIN,
    method: "GET",
    path: deploymentPath(ctx.fields),
    headers: authHeaders(ctx.credentials),
    timeoutMs: ctx.timeoutMs,
  });
}

async function patchDeployment(ctx, body) {
  return ctx.http.requestJson({
    origin: ORIGIN,
    method: "PATCH",
    path: deploymentPath(ctx.fields),
    headers: authHeaders(ctx.credentials, {
      "Content-Type": "application/strategic-merge-patch+json",
    }),
    body,
    timeoutMs: ctx.timeoutMs,
  });
}

connector({
  restart: {
    async send(ctx) {
      const current = await fetchDeployment(ctx);
      if (current.status < 200 || current.status > 299 || !current.json) {
        return noEffect(`check failed with HTTP ${current.status}`);
      }
      const replicas = current.json?.spec?.replicas;
      const rv = current.json?.metadata?.resourceVersion;
      if (replicas !== ctx.fields.pods || !rv) {
        return noEffect(`deployment replicas=${replicas} does not match expected pods=${ctx.fields.pods}`);
      }
      const res = await patchDeployment(ctx, {
        metadata: { resourceVersion: String(rv) },
        spec: {
          template: {
            metadata: {
              annotations: {
                "capgate.io/restart-key": ctx.key,
              },
            },
          },
        },
      });
      if (res.status >= 200 && res.status <= 299) {
        return succeeded(res.json ?? {});
      }
      if (NO_EFFECT_STATUSES.has(res.status)) {
        return noEffect(`kubernetes refused with HTTP ${res.status}`);
      }
      return uncertain(`kubernetes returned HTTP ${res.status}`);
    },
    async find(ctx) {
      const res = await fetchDeployment(ctx);
      if (res.status < 200 || res.status > 299 || !res.json) {
        return uncertain(`find failed with HTTP ${res.status}`);
      }
      if (Array.isArray(res.json)) {
        return conflict("unexpected list response for single deployment");
      }
      const seenKey = res.json?.spec?.template?.metadata?.annotations?.["capgate.io/restart-key"];
      if (seenKey !== ctx.key) {
        return uncertain("restart key not observed");
      }
      if (res.json?.spec?.replicas !== ctx.fields.pods) {
        return conflict("observed replica count differs from signed pods");
      }
      return succeeded(res.json);
    },
  },
  scale: {
    async send(ctx) {
      const current = await fetchDeployment(ctx);
      if (current.status < 200 || current.status > 299 || !current.json) {
        return noEffect(`check failed with HTTP ${current.status}`);
      }
      const rv = current.json?.metadata?.resourceVersion;
      if (!rv) {
        return noEffect("deployment missing metadata.resourceVersion");
      }
      const res = await patchDeployment(ctx, {
        metadata: {
          resourceVersion: String(rv),
          annotations: {
            "capgate.io/scale-key": ctx.key,
          },
        },
        spec: {
          replicas: ctx.fields.replicas,
        },
      });
      if (res.status >= 200 && res.status <= 299) {
        return succeeded(res.json ?? {});
      }
      if (NO_EFFECT_STATUSES.has(res.status)) {
        return noEffect(`kubernetes refused with HTTP ${res.status}`);
      }
      return uncertain(`kubernetes returned HTTP ${res.status}`);
    },
    async find(ctx) {
      const res = await fetchDeployment(ctx);
      if (res.status < 200 || res.status > 299 || !res.json) {
        return uncertain(`find failed with HTTP ${res.status}`);
      }
      if (Array.isArray(res.json)) {
        return conflict("unexpected list response for single deployment");
      }
      const seenKey = res.json?.metadata?.annotations?.["capgate.io/scale-key"];
      if (seenKey !== ctx.key) {
        return uncertain("scale key not observed");
      }
      if (res.json?.spec?.replicas !== ctx.fields.replicas) {
        return conflict("observed replica count differs from signed replicas");
      }
      return succeeded(res.json);
    },
  },
});
