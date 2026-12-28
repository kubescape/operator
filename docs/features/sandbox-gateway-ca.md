---
type: reality
status: active
owner: amirmalka
scope: repo
---

# Sandbox gateway CA

## Overview

The sandbox gateway decrypts sandboxed pods' TLS to AI providers on each node.
With the `sandboxGateway` capability, the operator holds one root CA for the
cluster and signs one short-lived intermediate per node for the gateway's node
controller, which mints leaf certificates with it. The node controller makes
the intermediate's key itself and sends only a signing request, so the key
never leaves the node. Prepared pods trust the root through the trust webhook
(see `sandbox-trust-webhook.md`). The code is `sandboxgateway/gatewayca`;
`main.go` starts it with `runSandboxGatewayCA`. No cert-manager is involved.

```
root (Secret, operator only) --signs, path length 0, 24h--> node A intermediate --signs--> leaf api.openai.com
                             \-------------------------> node B intermediate --signs--> leaf ...
root --(bundle ConfigMap, trust webhook)--> trusted by every prepared pod
```

## The root Secret

The roots live in the Secret `sandbox-gateway-root-ca` (type
`kubernetes.io/tls`) in the operator's namespace. The operator creates it on
first start. If two replicas start together, the one that loses the create
reads the winner's root back.

| Key | Content |
|---|---|
| `tls.crt`, `tls.key` | the signing root: ECDSA P-256, one year (`rootTTL`), path length 1 |
| `next.crt`, `next.key` | the next root, during a planned rotation only |
| `window-ends` | RFC 3339 time the next root starts signing, during a planned rotation only |
| `previous.crt` | the root a planned rotation retired; trusted, never used to sign, dropped when it expires. Its key is not kept |
| `emergency` | `true` after an emergency rotation, until the next planned one completes |

Whoever reads this Secret can mint a certificate every prepared pod trusts, so
only the operator's service account may read it; the node controllers never
receive it. Cluster admins and anyone else with Secret read in the namespace
can read it too, so turn on envelope encryption of Secrets on the cluster.

## Rotation

The operator re-reads the Secret every minute and applies the schedule. Every
change is logged with the fingerprints involved. When another replica updated
the Secret first, the write fails with a conflict and the operator reads the
Secret back at once and uses that replica's state, instead of keeping its own
until the next minute.

- **Planned.** When the signing root has less than `rootRotateBefore` (120
  days) left, the operator makes the next root and publishes both. Pods read
  their trust files at start, so a pod learns the next root only when it
  restarts. During the window (`rootOverlap`, 90 days, never past the current
  root's expiry) a node's intermediate is signed by the next root only once
  every prepared pod on the node lists the next root in its
  `sandbox.kubescape.io/gateway-prepared` annotation; until then it stays on
  the current root. No node moves in the first `rootNextGrace` (2 minutes)
  after the next root was made, so every replica has read it before any node
  is signed by it; without leader election, replicas read the Secret up to a
  minute apart. Pods the webhook did not prepare are never bound, so they
  do not hold a node back. When the window ends the next root signs
  everywhere, and the old root stays in the bundle as `previous.crt` until it
  expires. Pods that did not restart by then fail to verify the gateway's
  certificates. node-agent refuses to bind a pod whose prepared annotation
  lacks the root that signed its node's intermediate, which covers pending
  pods the webhook admitted before a rotation.
- **On request.** `kubectl annotate secret sandbox-gateway-root-ca
  sandbox.kubescape.io/rotate-root=planned` starts a planned rotation now. The
  operator removes the annotation once it acts on it.
- **Emergency.** `sandbox.kubescape.io/rotate-root=emergency` replaces the root
  at once and trusts nothing older, which is what a leaked root needs. Every
  prepared pod has to restart: until it does, its connections through the
  gateway fail. A signing root that has expired with no next root is replaced
  the same way.

The defaults never loop: `rootRotateBefore` is cut to a third of `rootTTL`
when it is not under half of it, and `rootOverlap` to three quarters of
`rootRotateBefore` when it is not under it.

## The trust bundle

The operator writes the ConfigMap `sandbox-gateway-trust` in its namespace:

| Key | Content | Read by |
|---|---|---|
| `ca.crt` | the trusted roots, PEM: previous (until it expires), current, next | the node controller, to verify the signing endpoint |
| `rotation.json` | `{"currentRoot": "<sha256>", "nextRoot": "<sha256>" or null, "windowEnds": "<RFC 3339>" or null, "emergency": false}` | node-agent |

A fingerprint is the SHA-256 of the certificate's DER, in lower-case hex.
Other keys in the ConfigMap are kept. A replica that loses the race to create
it reads it back and updates it.

The trust webhook mounts the bundle from a ConfigMap in the pod's own
namespace. At start, as soon as the caches have synced and the CA is ready,
and then every 30 seconds, the operator writes the same `ca.crt` into the
bundle ConfigMap of each namespace that an active `SandboxPolicy` or
`ClusterSandboxPolicy` with an `http` section covers, creating it (labelled
`sandbox.kubescape.io/gateway-trust-bundle: "true"`) when missing. It also
updates the ConfigMap of each namespace that has one with that label: the
webhook writes it for the first sandboxed pod of a namespace. The webhook
prepares a pod only when that ConfigMap holds the current root and, during a
rotation, the next root; when it does not, the webhook writes the current
bundle first. If it still does not, it leaves the pod unprepared and warns, so
a stale bundle never yields a bound pod that distrusts its node's
intermediate. Before the CA is ready it prepares nothing.

## Signing endpoint

The node controller makes a key in memory and posts a CSR:

```
POST https://<serviceName>.<namespace>.svc:<issuerPort>/v1/sandbox-gateway/intermediates
Authorization: Bearer <projected service-account token, audience sandbox-gateway.kubescape.io>
Content-Type: application/json

{"csr": "<PEM CERTIFICATE REQUEST>", "node": "<spec.nodeName from the downward API>"}

200 {"certificate": "<PEM>", "root": "<PEM of the root that signed it>", "rootFingerprint": "<sha256>", "notAfter": "<RFC 3339>"}
```

| Status | When |
|---|---|
| 400 | the body is not JSON; not a CSR, bad signature, or a key other than ECDSA P-256 or P-384 |
| 401 | no bearer token, or the TokenReview does not authenticate it for the audience (expired, revoked, another audience) |
| 403 | the token is not bound to a running pod of the gateway DaemonSet, or `node` is not that pod's node |
| 429 | this node got an intermediate less than 30 seconds ago; the request's source address is over its own limit (`issuerSourceRate`, `issuerSourceBurst`); or the endpoint is over its global limit (5 requests a second, burst 20, 16 in flight). The source limit is checked first, then the global one, both before any TokenReview; `Retry-After` is set |
| 503 | the CA is not ready, the API server could not be asked, or the root has expired |

Who gets one:

1. A TokenReview with the audience `sandbox-gateway.kubescape.io`; the status
   must be authenticated and list the audience.
2. The user is the gateway's service account (`sandboxGateway.serviceAccount`)
   in the operator's namespace, and the token is bound to a pod (the extras
   `authentication.kubernetes.io/pod-name` and `pod-uid`).
3. That pod is read back: same UID, same service account, not terminating or
   finished, scheduled, and controlled by the DaemonSet
   `sandboxGateway.daemonSet` whose UID matches.
4. The node is the pod's `spec.nodeName`. If the token carries
   `authentication.kubernetes.io/node-name`, it must match, and the request's
   `node` must match. A node can get an intermediate only for itself.

The intermediate takes only the key from the CSR; the CSR's subject and names
are ignored. It lives 24 hours (`intermediateTTL`, at most 7 days), never past
its root, has path length 0 (it can sign leaves, not further CAs), and its
common name is the node name (cut at 64 characters). It may sign any name,
in-cluster ones included, except the issuer's own service names
`<serviceName>.<namespace>.svc` and `<serviceName>.<namespace>.svc.cluster.local`
(and names under them; the match ignores case and covers wildcards). The
issuer's serving certificate is for those names and is signed by the root.
The node controller already accepts only a serving certificate signed directly
by the root (a verified chain of length 2), so a leaf from a node intermediate
is refused there first; the name exclusion is a second defense, for any client
that trusts the root without that check. Renaming `serviceName` should be
paired with an emergency root rotation (`sandbox.kubescape.io/rotate-root=emergency`),
which cuts off intermediates issued under the old name; the first defense does
not depend on names. Both lists come from the same
configuration, and the operator refuses to start with a blank or invalid
`serviceName`. An intermediate issued by an older operator
excludes all of `svc` and `cluster.local` until it is renewed. The node
controller renews at half its life. Every
issue is logged with the node, pod, serial and root, and the previous one this
replica issued for the node.

The source limit keys on the connection's peer address, never a forwarded
header, so one source flooding the endpoint uses up only its own bucket and
leaves the global budget to the others. At most `issuerMaxSources` addresses
are tracked; past that the least recently seen one is forgotten, and comes
back with a full bucket. It slows a flood from a few addresses; it does not
stop one from many, which is what the NetworkPolicy below is for.

The 30-second limit is checked before the readiness check (which lists the
node's pods), so a throttled retry costs the API server nothing, and again
under the lock before the intermediate is recorded. The lock is released
before the response is written, so a client that stops reading holds up no
other node, and records of expired intermediates are dropped on each issue.

The record of each node's last intermediate, the 30-second limit and the
rate limits are in memory and per replica. Nothing is revoked: an older intermediate stays valid
until it expires.

What this does not bound: an intermediate has no name constraints beyond the
issuer's names, so a leaked node key can mint any public or in-cluster name
for any prepared pod in the cluster until it expires. Whoever can create pods in the
operator's namespace can run a pod as the gateway's service account, set an
owner reference and a node name, and pass these checks; treat that namespace
like the root Secret.

The endpoint serves TLS with a leaf signed by the current root for
`<serviceName>.<namespace>.svc` and `.svc.cluster.local`, renewed at half of 24
hours and whenever the signing root changes. The node controller trusts
`ca.crt` from the ConfigMap, so no other CA has to reach it.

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
| `rootRotateBefore` | `2880h` |
| `rootOverlap` | `2160h` |
| `issuerSourceRate` | `1` (requests a second from one source address) |
| `issuerSourceBurst` | `5` |
| `issuerMaxSources` | `4096` |
| `rootNextGrace` | `2m` |

RBAC the operator needs:

- in its namespace: `get`, `update` on the Secret `sandbox-gateway-root-ca` and
  `create` on Secrets; `get`, `update` on the ConfigMap `sandbox-gateway-trust`
  and `create` on ConfigMaps; `get` on pods and DaemonSets;
- cluster-wide: `create` on `tokenreviews`; `list` on pods (the rotation
  check); `create` on ConfigMaps and `get`, `list`, `watch`, `update` on the
  bundle ConfigMap by name (the bundle sync).

Without them the operator logs the error and retries every minute; the rest of
the operator keeps running. If the signing listener itself fails (for example,
the port is taken), the operator stops, as it does when the admission server
fails, so the pod restarts instead of running with no issuer.

## What the chart needs

- The chart must ship a NetworkPolicy on the operator pods that admits to
  `issuerPort` only the gateway DaemonSet's pods. The endpoint takes
  unauthenticated requests, and each one that passes the rate limits costs a
  TokenReview, so without the policy any pod in the cluster can spend the
  budget the gateway pods share. Kubernetes leaves the policy for host-network
  sources to the CNI; if the gateway pods use the host network, admit the
  node addresses instead.
- The Service `serviceName` with `issuerPort`, and the RBAC listed above.
- An operator image released after v0.2.279. v0.2.279 has neither the CA nor
  the trust webhook (#626), nor the in-cluster names and issuer-name checks
  (#647, #648), nor the refresh shutdown fix (#654).

## Tests

`go test ./sandboxgateway/gatewayca/` covers the certificate profile, the
per-node chain (`TestPerNodeIntermediate`), each TokenReview refusal (expired,
wrong audience, wrong service account, unbound, wrong pod, wrong node) against
a fake API server, the root chosen per node during a rotation, the schedule
over five years (`TestPlanOverYears`), the emergency path and the Secret round
trip, and the per-source limit (`TestHandlerLimitsEachSource`).
`go test -tags=integration ./sandboxgateway/gatewayca/` runs k3s: real
TokenReviews of pod-bound tokens, node-b's token never yields node-a's
intermediate, the gateway's service account cannot read the root Secret, and a
planned rotation keeps a node with an old-root pod on the current root while a
node without one moves.
