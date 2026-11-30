---
type: reality
status: active
owner: amirmalka
scope: repo
---

# Sandbox gateway CA

## Overview

The sandbox gateway decrypts sandboxed pods' TLS to AI providers on each node.
Those pods trust one root CA. With the `sandboxGateway` capability, the operator
holds that root and signs one short-lived intermediate per node for the
gateway's node controller, which mints leaf certificates with it. The code is
`sandboxgateway/gatewayca`; `main.go` starts it with `runSandboxGatewayCA`.

## The root

- Created on first start: ECDSA P-256, one year (`sandboxGateway.rootTTL`),
  path length 1, so it can sign one level of intermediates.
- Kept in the Secret `sandbox-gateway-root-ca` (type `kubernetes.io/tls`) in the
  operator's namespace. Whoever reads it can mint a certificate every sandboxed
  pod trusts, so only the operator's service account may read it. Turn on
  envelope encryption of Secrets on the cluster.
- If two replicas start together, the one that loses the create reads the
  winner's root back.

Once the root has expired the operator signs nothing, the serving
certificate included. From 30 days before expiry it logs a warning at start and
on each issue. Rotation is not built yet.

## The trust ConfigMap

The operator writes `sandbox-gateway-trust` in its namespace:

| Key | Content | Read by |
|---|---|---|
| `ca.crt` | the root, PEM | the node controller, to verify the signing endpoint |
| `rotation.json` | `{"currentRoot": "<sha256>", "nextRoot": null, "windowEnds": null, "emergency": false}` | node-agent |

A fingerprint is the SHA-256 of the certificate's DER, in lower-case hex. Other
keys in the ConfigMap are kept. If `rotation.json` already names a `nextRoot`, the operator
leaves both keys as they are, so a restart or a rollback during a rotation does
not undo it.

## Intermediates

The node controller makes a key in memory and posts a CSR:

```
POST https://<serviceName>.<namespace>.svc:<issuerPort>/v1/sandbox-gateway/intermediates
Authorization: Bearer <projected service-account token, audience sandbox-gateway.kubescape.io>
{"csr": "<PEM CERTIFICATE REQUEST>"}

200 {"certificate": "<PEM>", "root": "<PEM>", "rootFingerprint": "<sha256>", "notAfter": "<RFC 3339>"}
```

| Status | When |
|---|---|
| 400 | not a CSR, bad signature, or a key other than ECDSA P-256 or P-384 |
| 401 | no bearer token, or the TokenReview does not accept it for the audience |
| 403 | the token is not bound to a running pod of the gateway DaemonSet |
| 429 | this node got an intermediate less than 30 seconds ago, or the endpoint is over its global limit (5 requests a second, burst 20, 16 in flight), checked before any TokenReview; `Retry-After` is set |
| 503 | the API server could not be asked, or the root has expired (body `root CA has expired`) |

Who gets one:

1. A TokenReview with the audience `sandbox-gateway.kubescape.io`.
2. The user is the gateway's service account (`sandboxGateway.serviceAccount`)
   in the operator's namespace, and the token is bound to a pod (the extras
   `authentication.kubernetes.io/pod-name` and `pod-uid`).
3. That pod is read back: same UID, same service account, not terminating or
   finished, scheduled, and controlled by the DaemonSet `sandboxGateway.daemonSet`
   whose UID matches.
4. The node is the pod's `spec.nodeName`. Nothing in the request names it. If
   the token carries `authentication.kubernetes.io/node-name`, it must match.

The intermediate takes only the key from the CSR. It lives 24 hours
(`sandboxGateway.intermediateTTL`), never past the root, and has path length 0.
Its common name is the node name (cut at 64 characters). It carries one name
constraint: it may not sign names under `svc` or `cluster.local`. The issuer's
own serving certificate is for such a name and is signed by the root, so a
leaked node key cannot impersonate the issuer. The node controller renews at
half its life. Every issue is logged with the node, pod and serial, and the
previous one this replica issued for the node.

The record of each node's last intermediate and the 30-second limit are in
memory and per replica. With two replicas, or after a restart, a node can get
a second intermediate sooner; nothing is revoked, so the older one stays valid
until it expires.

The endpoint serves TLS with a leaf signed by the root for
`<serviceName>.<namespace>.svc` and `.svc.cluster.local`, renewed at half of 24
hours. The node controller trusts `ca.crt` from the ConfigMap, so no other CA
has to reach it.

## Configuration

`config.json`, block `sandboxGateway`:

| Key | Default |
|---|---|
| `issuerPort` | 8446 |
| `serviceAccount` | `sandbox-gateway` |
| `daemonSet` | `sandbox-gateway` |
| `serviceName` | `operator` |
| `intermediateTTL` | `24h` |
| `rootTTL` | `8760h` |

RBAC the operator needs: `get`, `update` on the Secret `sandbox-gateway-root-ca`
and `create` on Secrets; `get`, `update` on the ConfigMap `sandbox-gateway-trust`
and `create` on ConfigMaps; `get` on pods and daemonsets in its namespace;
`create` on `tokenreviews`. Without them the operator logs the error and retries
every minute; the rest of the operator keeps running. If the signing listener
itself fails (for example, the port is taken), the operator stops, as it does
when the admission server fails, so the pod restarts instead of running with no
issuer.

## Tests

`go test ./sandboxgateway/...` covers the certificate profile, the per-node
chain (`TestPerNodeIntermediate`) and each refusal against a fake API server.
`go test -tags=integration ./sandboxgateway/...` runs k3s: real TokenReviews of
pod-bound tokens, node-b's token never yields node-a's intermediate, and the
gateway's service account cannot read the root Secret.
