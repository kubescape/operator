---
type: intent
status: active
owner: amirmalka
scope: cross-service
repos: [kubescape/operator, kubescape/helm-charts, kubescape/sandbox-gateway, kubescape/storage]
services: [operator, sandbox-gateway]
---

<!-- identifier-check: off -->

# Sandbox gateway: operator CA, trust injection, mesh exclusion and chart (SUB-9952)

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** The operator holds the gateway's root CA, issues one short-lived intermediate per node to the gateway's node controller, rotates the root without restarting customer workloads, and prepares sandboxed pods (trust bundle per runtime, mesh port exclusion, the prepared annotation). The kubescape-operator chart ships the gateway DaemonSet behind the `sandboxGateway` capability.

**Architecture:** A new `sandboxgateway` tree in the operator. `sandboxgateway/gatewayca` keeps the root in a Secret, publishes the trust ConfigMap and serves an HTTPS signing endpoint that authenticates the node controller with a TokenReview. Later PRs add `sandboxgateway/rotation` (the three-step root rotation) and `sandboxgateway/trustwebhook` (the mutating webhook). The node controller's signing client lives in kubescape/sandbox-gateway, behind the issuer interface its stand-in already implements.

**Tech stack:** Go, `client-go`, `crypto/x509`, Kubernetes admission webhooks, Helm, testcontainers k3s (already used by the operator's integration tests), kind for the mesh and BPF checks.

## Contracts this ticket produces

Names that other components already read. They are fixed; a change here needs the consumer changed too.

| Name | Shape | Read by |
|---|---|---|
| Pod annotation `sandbox.kubescape.io/gateway-prepared` | root fingerprints (SHA-256 of the DER, lower-case hex), comma separated | node-agent `httpgateway.PreparedAnnotation` |
| ConfigMap `sandbox-gateway-trust`, operator namespace, key `rotation.json` | `{"currentRoot","nextRoot","windowEnds","emergency"}`; `nextRoot` and `windowEnds` are `null` outside a rotation | node-agent `httpgateway.ReadRotation` |
| Same ConfigMap, key `ca.crt` | PEM bundle of every root a pod must trust now (one, or two during a rotation) | the webhook, the node controller (to verify the issuer) |
| `rootFingerprint` on `/healthz/certs` | same fingerprint format | node-agent; produced by the node controller from the root the operator returns |

New in this ticket, between the operator and the node controller only:

```
POST https://<operator service>.<namespace>.svc:<issuerPort>/v1/sandbox-gateway/intermediates
Authorization: Bearer <projected service-account token, audience sandbox-gateway.kubescape.io>
{"csr": "<PEM CERTIFICATE REQUEST, ECDSA P-256 or P-384>"}

200 {"certificate": "<PEM intermediate>", "root": "<PEM root>",
     "rootFingerprint": "<sha256 hex>", "notAfter": "<RFC 3339>"}
400 bad CSR   401 token not valid   403 not a gateway pod   429 asked again too soon   503 API server unreachable
```

The server certificate is a leaf signed by the current root for the operator Service's names. The node controller verifies it against `ca.crt` from the trust ConfigMap (mounted as a volume), so no other CA has to be distributed.

## Global constraints

- Root: one year, ECDSA P-256, path length 1, in Secret `sandbox-gateway-root-ca` (type `kubernetes.io/tls`) in the operator's namespace. Only the operator's service account may read it; the chart grants Secret access to that name only.
- Intermediate: 24 hours, path length 0, excluded DNS domains `svc` and `cluster.local`, never past the root's own expiry. The node controller renews at 12 hours. The key is made by the node controller and never sent.
- The node comes from the authenticated pod's `spec.nodeName`, never from the request. A token must be pod-bound (TokenReview extras `authentication.kubernetes.io/pod-name` and `pod-uid`); legacy Secret tokens are refused.
- The operator never restarts customer workloads.
- Webhook `failurePolicy: Ignore`: a pod the webhook did not prepare is left unbound by node-agent and goes direct; nothing blocks pod creation.
- Chart defaults (from the epic plan): 256 names, one-hour leaves, five-minute staleness, ports 18443 and 18444, intermediates 24h renewed at 12, root one year.
- Gateway images run as uid 65532. Sockets are mode 0660 with group `SANDBOX_GATEWAY_SOCKET_GID`; with Envoy as gid 101 the DaemonSet sets `SANDBOX_GATEWAY_SOCKET_GID=101` on the node controller and the processor and adds 101 to `supplementalGroups`. The hostPath is writable by 65532 and readable by gid 101. Debug HTTP servers bind loopback, have no authentication, and no Service ever exposes them.
- Out of scope: Istio ambient, GKE, AKS.

## PR split

One Jira subtask per PR. Every PR title and branch carries SUB-9952.

| # | Repo | Branch | Content | Depends on |
|---|---|---|---|---|
| 1 | operator | `feat/SUB-9952-intermediate-ca` | Root CA, trust ConfigMap (steady-state `rotation.json`), signing endpoint with TokenReview, config, docs | none |
| 2 | sandbox-gateway | `feat/SUB-9952-operator-issuer` | Node controller signing client: key in memory, CSR, bound token, renew at half, `canDecrypt:false` when renewals stop; compose test with the operator's endpoint | 1 |
| 3 | helm-charts | `feat/SUB-9952-operator-ca-rbac` | Operator RBAC (Secret by name, `tokenreviews` create, pods and daemonsets get), issuer port on the operator Service, `sandboxGateway` config block in the operator ConfigMap | 1 |
| 4 | operator | `feat/SUB-9952-root-rotation` | Rotation state machine, the per-node choice of signing root, `renewAfter` in the signing response | 1 |
| 5 | operator | `feat/SUB-9952-trust-webhook` | Mutating webhook: selection by policy objects with an `http` section, bundle ConfigMap volume, env per runtime, Java truststore, prepared annotation; init image with the Mozilla bundle | 1 |
| 6 | operator | `feat/SUB-9952-bundle-extend` | Copy-and-append init container on the workload's image, no-shell fallback and its report, Chromium NSS init container | 5 |
| 7 | operator | `feat/SUB-9952-mesh-exclusion` | Istio and Linkerd outbound-port annotations, merged; ordering and `reinvocationPolicy` checked on kind | 5 |
| 8 | storage | `feat/SUB-9952-unsupported-workloads` | New field on `SandboxGatewayNodeStatus` for workloads reported unsupported (pinned clients) | none |
| 9 | sandbox-gateway | `feat/SUB-9952-pinned-clients` | Per-source TLS failure detection from Envoy stats, reported as unsupported in the new field | 2, 8 |
| 10 | helm-charts | `feat/SUB-9952-gateway-daemonset` | Gateway DaemonSet, its RBAC, node-agent's ConfigMap Role, hostPath and bpffs, NetworkPolicy, webhook config, values, the outbound-limit inputs for node-agent (gateway pod label, exception list) | 3, 5 |
| 11 | (spike) | `spike/SUB-9952-draining-rollout` | Surge rollout that drains; result recorded on SUB-9956 | 10 |
| 12 | operator | `test/SUB-9952-runtime-matrix` | Runtime matrix and `AWS_CA_BUNDLE` check (AWS CLI and the Go SDK v2) | 6, 10 |

kubescape/sandbox-gateway and kubescape/storage are not on the ticket's repo list. PRs 2 and 9 are in sandbox-gateway because the node controller is the other half of the signing endpoint and owns Envoy's stats; PR 8 is in storage because the status kind lives there.

Out of this ticket (decided 2026-11-30, owned by node-agent in new tickets): the gateway's outbound-connection limit and the `cgroup/getsockopt` program for passthrough. This ticket only supplies the chart inputs (PR 10).

## PR 1. Root CA and per-node intermediates (`feat/SUB-9952-intermediate-ca`)

Files:

- `sandboxgateway/gatewayca/root.go`: `NewRoot`, `EnsureRoot` (load or create the Secret; on `AlreadyExists` read it back, so two operator replicas agree), `Fingerprint`.
- `sandboxgateway/gatewayca/trust.go`: `PublishTrust` writes `ca.crt` and a steady-state `rotation.json` into `sandbox-gateway-trust`, keeping any other key.
- `sandboxgateway/gatewayca/issue.go`: `Issuer.Issue(csrPEM, node)`: parses and checks the CSR signature and key type; subject, extensions and lifetime come from the operator, never the CSR; `svc` and `cluster.local` are excluded names.
- `sandboxgateway/gatewayca/auth.go`: `Authenticator.Authenticate(ctx, token)`: TokenReview with the gateway audience, service-account user, pod-bound extras, the pod read back by name with matching UID, service account, a controller owner reference to the gateway DaemonSet (UID checked against the live DaemonSet), not terminating, scheduled; when the token carries `node-name` it must match.
- `sandboxgateway/gatewayca/server.go`: the HTTP handler, a global rate and in-flight limit before any TokenReview, a per-node minimum interval between issues (per replica, in memory), TLS with a serving leaf from the root renewed at half; nothing is signed once the root has expired.
- `sandboxgateway/gatewayca/run.go`: `Run` ensures the root (retrying while RBAC or the API is missing), publishes trust and serves.
- `config/config.go`: `Capabilities.SandboxGateway`, `Config.SandboxGateway` (`issuerPort` 8446, `serviceAccount`, `daemonSet`, `serviceName`, `intermediateTTL`, `rootTTL`), `OperatorConfig.SandboxGatewayEnabled`.
- `main.go`: start `gatewayca.Run` when the capability is on.
- `docs/features/sandbox-gateway-ca.md`: the feature doc.

Tests:

- [ ] `TestPerNodeIntermediate` (port of the PoC): a client trusting only the root verifies a leaf minted from a node intermediate; a leaf from another root's intermediate does not verify; the leaf stops verifying once the intermediate expires.
- [ ] Issuer: path length 0, 24h, capped at the root's expiry, subject from the operator, CSR extensions ignored, bad signature and RSA keys refused.
- [ ] Authenticator, fake clientset: wrong audience, wrong service account, unbound token, UID mismatch, pod not owned by the gateway DaemonSet, DaemonSet UID mismatch, terminating pod, unscheduled pod, `node-name` extra disagreeing with the pod.
- [ ] Server: 401, 403, 400, 429, 503; the returned intermediate names the authenticated pod's node, whatever the body says.
- [ ] Integration (`-tags=integration`, k3s): a token requested for gateway pod A on node `node-a` gets an intermediate for `node-a`; a token for pod B on `node-b` gets `node-b`, never `node-a`; a token for a pod of another service account gets 403; a plain token with the wrong audience gets 401. TokenReview runs against the real API server.
- [ ] Integration, k3s: with RBAC that mirrors the chart's, the operator's service account can read the root Secret and the gateway's service account cannot (SubjectAccessReview). PR 3 swaps the mirror for the rendered chart.

## PR 2. Node controller signing client (sandbox-gateway)

- [ ] `internal/ca.OperatorIssuer` beside `SelfSigned`, same `Issue`/`Run` shape: P-256 key in memory, CSR, token from the projected volume (re-read on change), TLS verified against the mounted `ca.crt`, renew at half, retry every minute on failure, `Authority.Replace` on success.
- [ ] The client requires the issuer's chain to be exactly one certificate, signed directly by a root in `ca.crt`. A chain through any intermediate is refused, so a node intermediate can never pass as the issuer.
- [ ] `cmd/node-controller`: `-issuer-url`, `-issuer-token`, `-trust-bundle`; the stand-in stays the default when `-issuer-url` is empty.
- [ ] Tests: compose stack with the operator image in a test mode (static TokenReview stub) issuing 2-minute intermediates; stop it and `/healthz/certs` turns `canDecrypt:false` within one leaf lifetime of expiry; a new root (operator restarted on a new Secret) moves `rootFingerprint`.

## PR 3. Operator RBAC and Service (helm-charts)

- [ ] Role rule: `secrets` `get`, `update` with `resourceNames: [sandbox-gateway-root-ca]`, and `create` (which cannot be scoped by name); `configmaps` `get`, `create`, `update` on `sandbox-gateway-trust`.
- [ ] ClusterRole: `tokenreviews` create; `pods`, `daemonsets` get in the operator namespace (Role).
- [ ] Operator Service: issuer port.
- [ ] Operator ConfigMap: `sandboxGateway` block when the capability is on.
- [ ] The operator integration test renders the chart (the CI job already checks it out) and runs the Secret check against the rendered RBAC.

## PR 4. Root rotation (operator)

- [ ] Rotation state kept in the root Secret: `tls.crt`/`tls.key` (current), `next.crt`/`next.key`, `window-ends`, `emergency`.
- [ ] Step 1 at expiry minus 90 days (or on demand): make the next root, publish both in `ca.crt`, write `nextRoot` and `windowEnds`. New pods get both; the webhook stamps both fingerprints.
- [ ] Step 2: the issuer signs a node's intermediate with the next root as soon as every bound pod on the node carries it (the operator reads pods on the node and their annotation; bound pods from `SandboxPolicyNodeStatus`), otherwise with the current root. Pods lacking it are reported by node-agent (`http.needRestart`).
- [ ] Step 3 at `windowEnds` (or at once with `emergency`): every node signs with the next root; node-agent has already unbound pods lacking it. When every node's `rootFingerprint` (C4, read from `SandboxGatewayNodeStatus` or the trust state) is the next root, move `currentRoot`, clear `nextRoot`, drop the old root from `ca.crt`.
- [ ] Trigger: an annotation on the root Secret (`sandbox.kubescape.io/rotate: planned|emergency`), so it can be driven by hand and in tests.
- [ ] Tests: state machine unit tests with a fake clock for each step, emergency, a node whose pods all restarted moving early, a pod that never restarts (unbound at the window end, node then moves), a restarted pod bound again. The cross-component cases run on kind with node-agent (PR 10): driven only through `rotation.json`, observed only through `rootFingerprint`.

- [ ] `renewAfter` (RFC 3339) in the signing response: half the intermediate's life normally, shortened while a rotation is open so a node can move to the next root as soon as it is allowed. PR 2's client honours it when present.

## PR 5. Trust webhook (operator)

- [ ] Selection: informers on `SandboxPolicy` and `ClusterSandboxPolicy` with an `http` section and `spec.mode` not `off`, the same rule as the node controller's node view.
- [ ] Mutation: volume from `sandbox-gateway-trust` (`ca.crt`), an emptyDir holding the combined bundle and the Java truststore built by an init container from the operator's init image (Mozilla bundle + roots; `cacerts` + roots via `keytool`), env per the design's runtime table, extend-never-replace for each variable, annotation `sandbox.kubescape.io/gateway-prepared` with every root in `ca.crt`.
- [ ] `JAVA_TOOL_OPTIONS`: append `-Djavax.net.ssl.trustStore=... -Djavax.net.ssl.trustStorePassword=...` to an existing value.
- [ ] Tests: JSON patch golden tests per runtime; existing `SSL_CERT_FILE` untouched here (PR 6 extends it); a pod created before its policy gets nothing and node-agent reports it (kind).

## PR 6. Bundle extension and Chromium (operator)

- [ ] Where the pod sets one of the bundle variables: an init container on the workload's image runs `cat "$X" /ca/ca.crt > /bundle/x.pem` and the variable points at the copy. No shell (the init container fails its first command): fall back to Mozilla + roots and record `sandbox.kubescape.io/gateway-bundle-fallback` on the pod plus an event.
- [ ] Chromium: an init container with `certutil` imports the roots into `$HOME/.pki/nssdb` on a shared volume.
- [ ] Tests: an image with an extra root in its own bundle keeps it (kind); distroless falls back and is reported.

## PR 7. Mesh exclusion (operator)

- [ ] Merge `18443` into `traffic.sidecar.istio.io/excludeOutboundPorts` and `config.linkerd.io/skip-outbound-ports`.
- [ ] Ordering: our webhook name sorts and runs before both injectors, and `reinvocationPolicy: IfNeeded` covers a later injector rewriting annotations. Verified on kind with Istio sidecar mode and Linkerd.
- [ ] Attribution on both meshes: kind with node-agent's redirect on the CI runner's kernel; EKS repeats it once in SUB-9956.

## PR 8. Unsupported-workload field (storage)

- [ ] `SandboxGatewayNodeStatus.status` gains a list of workloads reported unsupported (namespace, controller, host, failure count, last seen), bounded like `rejectedPatterns`. Released in a storage version before PR 9.

## PR 9. Pinned clients (sandbox-gateway)

- [ ] The node controller reads per-chain `ssl.connection_error` and handshake failures by source from Envoy stats, and reports workloads that keep failing as unsupported in the field from PR 8. `http.decrypt.passthrough` is already honoured by the node view and node-agent's redirect.

## PR 10. Gateway DaemonSet (helm-charts)

- [ ] DaemonSet on the host network: Envoy (gid 101), node controller and processor (uid 65532, `SANDBOX_GATEWAY_SOCKET_GID=101`, `supplementalGroups: [101]`), hostPath `/run/kubescape-sandbox/` (DirectoryOrCreate, an init step sets owner 65532 and group 101), bpffs `/sys/fs/bpf` read-only with `CAP_BPF` for the processor and the node controller, the trust ConfigMap and a projected token (audience `sandbox-gateway.kubescape.io`) for the node controller.
- [ ] RBAC: processor reads `SandboxPolicy`/`ClusterSandboxPolicy`; node controller writes `SandboxGatewayNodeStatus` (extends the existing `sandbox-gateway` ClusterRole) and lists pods, namespaces and policy objects.
- [ ] node-agent: Role and RoleBinding for `get`/`watch` on ConfigMap `sandbox-gateway-trust` by name, in the operator namespace.
- [ ] NetworkPolicy: node-agent egress to 18444.
- [ ] MutatingWebhookConfiguration for the trust webhook, `failurePolicy: Ignore`, `reinvocationPolicy: IfNeeded`.
- [ ] Outbound-limit inputs for node-agent's program: the gateway pod label and the exception list (API server endpoints, cluster DNS, OTLP endpoint) as values passed to node-agent's config.
- [ ] Values: name cap 256, leaf TTL 1h, staleness 5m, ports 18443 and 18444, gate timers, intermediate 24h, root 8760h.
- [ ] Tests: chart unit tests; k3s SubjectAccessReview checks (node-agent reads that ConfigMap and no other, gateway SA cannot read the root Secret); kind: the processor reads `conns` from the mounted bpffs with only `CAP_BPF`.

## PR 11. Spike: a rollout that drains

- [ ] DaemonSet `maxSurge: 1, maxUnavailable: 0` with `SO_REUSEPORT` on 18443 and 18444, the old pod draining for its drain time. Run on kind: a long stream across the rollout is not cut, the gate never opens. Record on SUB-9956.

## PR 12. Runtime matrix and AWS CA bundle

- [ ] For Node, Python (requests, httpx), Go, Rust (rustls with OS roots, native-tls), Java and Chromium: a pod prepared by the webhook completes a decrypted call through the gateway and still reaches a non-AI HTTPS host.
- [ ] `AWS_CA_BUNDLE` with the AWS CLI v2 and the Go SDK v2 against a TLS endpoint signed by a node intermediate, and against a public AWS endpoint (passthrough) with the bundle that includes Mozilla roots.

## Outbound limit and `cgroup/getsockopt` (decided)

Both are owned by node-agent, in their own tickets. A NetworkPolicy is not enforced on host-network pods by most CNIs, a gateway that loaded its own limit could detach it, and the `cgroup/getsockopt` program reads `conns`, which node-agent's redirect loader writes. This ticket's chart passes the gateway pod label and the exception list (PR 10), keeps the listener port the same in both components, and still ships the NetworkPolicy as a second guard where the CNI honours it.

## How each test runs without EKS

| Test | Where |
|---|---|
| Root-only client verifies a node leaf | unit (PR 1) |
| Another node's token gets nothing | k3s via testcontainers, CI integration job (PR 1) |
| Root Secret unreadable by the node controller's SA | k3s SAR (PR 1 mirror, PR 3 rendered chart) |
| Unrenewed intermediate gives `canDecrypt:false` | sandbox-gateway compose (PR 2) |
| Rotation cases, emergency, driven by `rotation.json`, observed by `rootFingerprint` | unit with a fake clock (PR 4); kind with node-agent and the gateway (after PR 10) |
| Existing `SSL_CERT_FILE` extended, image roots kept | kind (PR 6) |
| Pre-existing pod reported, not bound | kind with node-agent (PR 5, after PR 10) |
| node-agent reads only that ConfigMap | k3s SAR on the rendered chart (PR 10) |
| Processor reads `conns` with only `CAP_BPF` | kind on a Linux runner (PR 10) |
| Each runtime decrypts and still reaches a non-AI host | kind (PR 12) |
| Meshed pods attributed on Istio and Linkerd | kind (PR 7) |
| `AWS_CA_BUNDLE` with AWS CLI and Go SDK v2 | docker against a local TLS endpoint; one public call (PR 12) |

Needs EKS: the meshed attribution and the runtime matrix repeated on EKS nodes (AL2023 and Bottlerocket kernels, VPC CNI), the outbound limit against the VPC CNI and EKS API server endpoints, and the ticket's done-when check (chart with the capability on, a restarted pod of each runtime decrypted). Those run in SUB-9956.

## Decisions (2026-11-30)

1. The signing endpoint stays a TokenReview over HTTPS, as built in PR 1; no switch to the `CertificateSigningRequest` API.
2. The pinned-client "unsupported" report is a new field on `SandboxGatewayNodeStatus` (PR 8, storage), before PR 9.
3. `renewAfter` is added to the signing response in the rotation PR (PR 4).
4. The outbound limit and the `cgroup/getsockopt` program belong to node-agent (see above).
