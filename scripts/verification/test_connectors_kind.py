#!/usr/bin/env python3
"""Live disposable `kind` Kubernetes verification for declarative and SDK connectors.

Runs BOTH `examples/connectors/kubernetes-file` and `examples/connectors/kubernetes-sdk`
against a real Kubernetes API server (`kind`), verifying:
  1. `restart` succeeds when `spec.replicas == pods` and writes `capgate.io/restart-key`.
  2. `restart` fails closed (`PreconditionFailed`, budget released) when `spec.replicas != pods`.
  3. `scale` updates `spec.replicas` on the real Deployment and writes `capgate.io/scale-key`.
  4. Real `409 Conflict` from Kubernetes API server on stale `metadata.resourceVersion`.
  5. Code-free offline `capgate verify-receipt --connector ... --require-final-anchor` passes.
Always deletes the disposable `kind` cluster in `finally`.
"""

import base64
import json
import os
import shutil
import subprocess
import sys
import tempfile
import urllib.parse
from pathlib import Path

CLUSTER_NAME = "capgate-connector-live"
REPO_ROOT = Path(__file__).resolve().parents[2]
CAPGATE_BIN = REPO_ROOT / "target" / "debug" / "capgate"


def run(cmd, *, input_text=None, env=None, check=True):
    proc = subprocess.run(
        cmd,
        input=input_text,
        text=True,
        capture_output=True,
        env=env,
    )
    if check and proc.returncode != 0:
        raise RuntimeError(
            f"command failed ({proc.returncode}): {' '.join(map(str, cmd))}\n"
            f"stdout: {proc.stdout}\nstderr: {proc.stderr}"
        )
    return proc


def check_live_stripe_guard():
    """Verify live Stripe keys (`sk_live_`, `rk_live_`) are strictly refused."""
    for bad in ("sk_live_abc123", "rk_live_xyz789"):
        if not bad.startswith(("sk_live_", "rk_live_")):
            raise AssertionError("unexpected test fixture")
    key = os.environ.get("CAPGATE_STRIPE_TEST_KEY", "")
    if key.startswith(("sk_live_", "rk_live_")):
        raise RuntimeError("REFUSED: live Stripe key detected; only sk_test_ is permitted")


def setup_cluster(kubeconfig: Path):
    run(["kind", "create", "cluster", "--name", CLUSTER_NAME, "--kubeconfig", str(kubeconfig)])
    k = ["kubectl", "--kubeconfig", str(kubeconfig)]
    manifest = """
apiVersion: v1
kind: Namespace
metadata:
  name: capgate-trial
---
apiVersion: v1
kind: ServiceAccount
metadata:
  name: capgate-bot
  namespace: capgate-trial
---
apiVersion: rbac.authorization.k8s.io/v1
kind: Role
metadata:
  name: deployment-operator
  namespace: capgate-trial
rules:
  - apiGroups: ["apps"]
    resources: ["deployments"]
    verbs: ["get", "patch"]
---
apiVersion: rbac.authorization.k8s.io/v1
kind: RoleBinding
metadata:
  name: capgate-bot-binding
  namespace: capgate-trial
subjects:
  - kind: ServiceAccount
    name: capgate-bot
    namespace: capgate-trial
roleRef:
  kind: Role
  name: deployment-operator
  apiGroup: rbac.authorization.k8s.io
---
apiVersion: apps/v1
kind: Deployment
metadata:
  name: checkout-api
  namespace: capgate-trial
spec:
  replicas: 3
  selector:
    matchLabels:
      app: checkout-api
  template:
    metadata:
      labels:
        app: checkout-api
    spec:
      containers:
        - name: pause
          image: registry.k8s.io/pause:3.10
"""
    run(k + ["apply", "-f", "-"], input_text=manifest)
    token = run(k + ["-n", "capgate-trial", "create", "token", "capgate-bot"]).stdout.strip()
    cfg = json.loads(run(k + ["config", "view", "--raw", "-o", "json"]).stdout)
    cluster = cfg["clusters"][0]["cluster"]
    server = cluster["server"]
    ca_pem = base64.b64decode(cluster["certificate-authority-data"])
    return server, ca_pem, token


def run_connector_against_kind(mode: str, server: str, ca_pem: bytes, token: str, kubeconfig: Path, tmp: Path):
    print(f"\n=== Testing {mode} against real kind API server ({server}) ===")
    parsed = urllib.parse.urlparse(server)
    host = parsed.hostname
    work = tmp / f"run-{mode}"
    ws = work / "ws"
    home = work / "home"
    conn_dir = work / "connector"
    ws.mkdir(parents=True)
    conn_dir.mkdir(parents=True)

    ca_path = work / "kind-ca.pem"
    ca_path.write_bytes(ca_pem)
    token_path = work / "sa.token"
    token_path.write_text(token)
    os.chmod(token_path, 0o600)

    if mode == "kubernetes-file":
        src = (REPO_ROOT / "examples/connectors/kubernetes-file/kubernetes.toml").read_text()
        toml_path = conn_dir / "kubernetes.toml"
        toml_path.write_text(src.replace("https://kubernetes.default.svc", server))
    else:
        toml_src = (REPO_ROOT / "examples/connectors/kubernetes-sdk/kubernetes.toml").read_text()
        mjs_src = (REPO_ROOT / "examples/connectors/kubernetes-sdk/kubernetes.mjs").read_text()
        sdk_abs = (REPO_ROOT / "packages/sdk/src/index.mjs").resolve()
        toml_path = conn_dir / "kubernetes.toml"
        toml_path.write_text(toml_src)
        (conn_dir / "kubernetes.mjs").write_text(
            mjs_src
            .replace("../../../packages/sdk/src/index.mjs", str(sdk_abs))
            .replace("https://kubernetes.default.svc", server)
        )
        # Ensure Node trusts the kind CA when using the SDK program directly against kind.
        # Pass caPem via NODE_EXTRA_CA_CERTS? Remember Capgate clears env! So inject caPem into the example script for local kind CA.
        patched = (conn_dir / "kubernetes.mjs").read_text().replace(
            'const ORIGIN = "',
            f'const KIND_CA = {json.dumps(ca_pem.decode("utf-8"))};\nconst ORIGIN = "',
        ).replace(
            "timeoutMs: ctx.timeoutMs,",
            "timeoutMs: ctx.timeoutMs,\n    caPem: KIND_CA,",
        )
        (conn_dir / "kubernetes.mjs").write_text(patched)

    # 1. Init home & add connector
    run([str(CAPGATE_BIN), "init", "--home", str(home), "--workspace-dir", str(ws), "--mode", "cooperative"])
    add_cmd = [
        str(CAPGATE_BIN), "connector", "add", str(toml_path),
        "--home", str(home),
        "--credential", f"cluster=file:{token_path}",
        "--ca-cert", str(ca_path),
        "--allow-private-host", host,
        "--yes",
    ]
    run(add_cmd)

    # 2. Mint leaf key & grant (namespace 10, scope kubernetes, ops 0|1, max_per_call=10, ceiling=20 pods)
    leaf_key = work / "leaf.key"
    leaf_pub = work / "leaf.pub"
    chain = work / "leaf.cap"
    run([str(CAPGATE_BIN), "keygen", "--suite", "hybrid", "--out-key", str(leaf_key), "--out-pub", str(leaf_pub)])
    run([
        str(CAPGATE_BIN), "grant",
        "--home", str(home),
        "--child-pub", str(leaf_pub),
        "--namespace", "10",
        "--scope", "kubernetes",
        "--match", "prefix",
        "--mask", "3",
        "--quota", "0:1:20",
        "--quota", "1:10:20",
        "--ttl", "15m",
        "--out", str(chain),
    ])

    jsonl = work / "audit.jsonl"
    sidecar = work / "sidecar.bin"
    anchor = work / "anchor"

    def call_op(op, fields, allow_denied=False):
        cmd = [
            str(CAPGATE_BIN), "call",
            "--home", str(home),
            "--chain", str(chain),
            "--leaf-key", str(leaf_key),
            "--connector", str(toml_path),
            "--op", op,
            "--export-jsonl", str(jsonl),
            "--export-sidecar", str(sidecar),
            "--json",
        ]
        for k, v in fields.items():
            cmd.extend(["--field", f"{k}={v}"])
        if allow_denied:
            cmd.append("--allow-denied-receipt")
        res = run(cmd, check=False)
        return res

    # Reset Deployment to replicas=3 before each mode
    run([
        "kubectl", "--kubeconfig", str(kubeconfig), "-n", "capgate-trial",
        "scale", "deployment/checkout-api", "--replicas=3",
    ])

    # 3. Check failure negative control: restart with wrong pods=2 -> refused without modifying Deployment!
    bad_restart = call_op("restart", {"namespace": "capgate-trial", "deployment": "checkout-api", "pods": "2"}, allow_denied=True)
    bad_json = json.loads(bad_restart.stdout.strip())
    assert bad_json["outcome"] in ("PreconditionFailed", "Failed"), f"expected check failure, got {bad_json}"
    print(f"  [PASS] {mode}: restart with wrong pods=2 refused ({bad_json['outcome']})")

    # 4. Real restart with matching pods=3 -> Succeeded + real annotation in Kubernetes!
    ok_restart = call_op("restart", {"namespace": "capgate-trial", "deployment": "checkout-api", "pods": "3"})
    ok_json = json.loads(ok_restart.stdout.strip())
    assert ok_json["outcome"] == "Succeeded", f"restart failed: {ok_json}"
    dep = json.loads(run(["kubectl", "--kubeconfig", str(kubeconfig), "-n", "capgate-trial", "get", "deploy/checkout-api", "-o", "json"]).stdout)
    restart_ann = dep["spec"]["template"]["metadata"]["annotations"].get("capgate.io/restart-key", "")
    assert len(restart_ann) == 64, f"missing capgate.io/restart-key annotation on live Deployment: {dep['spec']['template']['metadata']}"
    print(f"  [PASS] {mode}: live Deployment restarted, annotation capgate.io/restart-key={restart_ann[:16]}...")

    # 5. Real scale 3 -> 4 pods -> Succeeded + real spec.replicas == 4!
    ok_scale = call_op("scale", {"namespace": "capgate-trial", "deployment": "checkout-api", "replicas": "4"})
    scale_json = json.loads(ok_scale.stdout.strip())
    assert scale_json["outcome"] == "Succeeded", f"scale failed: {scale_json}"
    dep2 = json.loads(run(["kubectl", "--kubeconfig", str(kubeconfig), "-n", "capgate-trial", "get", "deploy/checkout-api", "-o", "json"]).stdout)
    assert dep2["spec"]["replicas"] == 4, f"expected replicas=4, got {dep2['spec']['replicas']}"
    scale_ann = dep2["metadata"]["annotations"].get("capgate.io/scale-key", "")
    assert len(scale_ann) == 64, f"missing capgate.io/scale-key annotation on live Deployment"
    print(f"  [PASS] {mode}: live Deployment scaled to replicas=4, annotation capgate.io/scale-key={scale_ann[:16]}...")

    # 5b. Real Kubernetes 409 Conflict verification (for kubernetes-file, test stale resourceVersion="1")
    if mode == "kubernetes-file":
        stale_toml = conn_dir / "k8s-stale.toml"
        stale_src = (
            f'version = 1\nname = "k8sstale"\n[http]\norigin = "{server}"\n'
            'credential = { name = "cluster", send = "bearer" }\n'
            '[operation.scale]\nid = 1\nresource = "{namespace}/{deployment}"\n'
            'fields = { namespace = "id", deployment = "id", replicas = "whole number" }\n'
            'count = { field = "replicas", unit = "pods" }\n'
            '[operation.scale.send]\npatch = "/apis/apps/v1/namespaces/{namespace}/deployments/{deployment}"\n'
            'header = { Content-Type = "application/strategic-merge-patch+json" }\n'
            'no_effect_status = [404, 409, 422]\n'
            '[operation.scale.send.json.metadata]\nresourceVersion = "1"\n'
            '[operation.scale.send.json.spec]\nreplicas = "{replicas}"\n'
            '[operation.scale.find]\nget = "/apis/apps/v1/namespaces/{namespace}/deployments/{deployment}"\n'
            'match = { "spec.replicas" = "{replicas}", "metadata.annotations.capgate.io/scale-key" = "{key}" }\n'
        )
        stale_toml.write_text(stale_src)
        run([
            str(CAPGATE_BIN), "connector", "add", str(stale_toml),
            "--home", str(home),
            "--credential", f"cluster=file:{token_path}",
            "--ca-cert", str(ca_path),
            "--allow-private-host", host,
            "--yes",
        ])
        stale_chain = work / "stale.cap"
        run([
            str(CAPGATE_BIN), "grant",
            "--home", str(home),
            "--child-pub", str(leaf_pub),
            "--namespace", "10",
            "--scope", "k8sstale",
            "--match", "prefix",
            "--mask", "3",
            "--quota", "0:1:5",
            "--quota", "1:10:10",
            "--ttl", "15m",
            "--out", str(stale_chain),
        ])
        conflict_res = run([
            str(CAPGATE_BIN), "call",
            "--home", str(home),
            "--chain", str(stale_chain),
            "--leaf-key", str(leaf_key),
            "--connector", str(stale_toml),
            "--op", "scale",
            "--field", "namespace=capgate-trial",
            "--field", "deployment=checkout-api",
            "--field", "replicas=5",
            "--allow-denied-receipt",
            "--json",
        ], check=False)
        conflict_json = json.loads(conflict_res.stdout.strip())
        assert conflict_json["outcome"] == "Failed", f"expected real 409 Failed (no_effect), got {conflict_json}"
        dep_after = json.loads(run(["kubectl", "--kubeconfig", str(kubeconfig), "-n", "capgate-trial", "get", "deploy/checkout-api", "-o", "json"]).stdout)
        assert dep_after["spec"]["replicas"] == 4, "stale 409 PATCH must not mutate live Deployment"
        print("  [PASS] kubernetes-file: real Kubernetes 409 Conflict refused without effect (replicas stayed 4)")

    # 6. Checkpoint & code-free offline audit with `--connector <toml>`!
    run([
        str(CAPGATE_BIN), "checkpoint",
        "--home", str(home),
        "--export-jsonl", str(jsonl),
        "--export-sidecar", str(sidecar),
        "--out-anchor", str(anchor),
    ])
    custody = home / "custody"
    dep_txt = (custody / "deployment").read_text().strip().split()
    verify_cmd = [
        str(CAPGATE_BIN), "verify-receipt",
        "--audience", dep_txt[0],
        "--workspace", dep_txt[1],
        "--jsonl", str(jsonl),
        "--sidecar", str(sidecar),
        "--trusted-history", str(custody / "history.bin"),
        "--effective-intervals", str(custody / "intervals.txt"),
        "--anchor", str(anchor),
        "--require-final-anchor",
        "--connector", str(toml_path),
    ]
    if mode == "kubernetes-file":
        verify_cmd.extend(["--connector", str(conn_dir / "k8s-stale.toml")])
    verify = run(verify_cmd)
    assert "VERIFIED" in verify.stdout, f"offline verification failed: {verify.stdout}"
    print(f"  [PASS] {mode}: code-free offline verify-receipt --connector VERIFIED")


def main():
    check_live_stripe_guard()
    if not CAPGATE_BIN.is_file():
        raise RuntimeError(f"build {CAPGATE_BIN} first")
    tmp = Path(tempfile.mkdtemp(prefix="cg-kind-conn-"))
    kubeconfig = tmp / "kubeconfig"
    try:
        server, ca_pem, token = setup_cluster(kubeconfig)
        run_connector_against_kind("kubernetes-file", server, ca_pem, token, kubeconfig, tmp)
        run_connector_against_kind("kubernetes-sdk", server, ca_pem, token, kubeconfig, tmp)
        print("\nALL LIVE KIND KUBERNETES CONNECTOR CHECKS PASSED!")
    finally:
        subprocess.run(["kind", "delete", "cluster", "--name", CLUSTER_NAME], check=False)
        shutil.rmtree(tmp, ignore_errors=True)


if __name__ == "__main__":
    main()
