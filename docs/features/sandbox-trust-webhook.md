---
type: reality
status: active
owner: amirmalka
scope: repo
---

# Sandbox gateway trust webhook

## Overview

The sandbox gateway decrypts sandboxed pods' TLS to AI providers on each node.
For a pod's clients to accept the gateway's certificates, the pod has to trust
the gateway's root CA. With the `sandboxGateway` capability, the operator's
admission server also runs a mutating webhook at
`/mutate/sandbox-gateway-trust` that prepares new pods for this. The code is
`sandboxgateway/trustwebhook`; the init container's binary is
`cmd/sandbox-trust-init` (logic in `sandboxgateway/trustinit`), shipped in the
operator image.

The webhook is served by the admission server and uses its certificate, so it
needs the `admissionController` capability too. Without it the operator logs a
warning and does not serve the webhook.

## Which pods

The webhook prepares a pod at creation in two cases:

- The pod has the sandbox label `kubescape.io/sandbox: "true"` (the backend
  sets it on the workload's pod template). No policy is necessary. Every
  regular container is selected, and the containers that policies name (below)
  are added. So a sandboxed pod goes through the gateway from its first start,
  in observe-only mode when no policy has an `http` section. A gateway rule
  added later applies with no restart. The label does not prepare a pod that
  the gateway cannot serve: a pod on the host network, and a pod in
  `kube-system` or in the operator's own namespace. When the policy cache has
  not synced yet (for example just after an operator restart) or the pod's
  namespace cannot be read, a labelled pod is left unprepared and its creator
  gets an admission warning. A pod without the label gets no warning then.
  Operator v0.2.307 and older do not have this case: they prepare a pod only
  through a policy with an `http` section.
- An active `SandboxPolicy` (same namespace) or `ClusterSandboxPolicy` (by
  namespace selector) with an `http` section selects it: `spec.mode` is not
  `off`, the pod selector matches, and at least one of the pod's containers
  matches `spec.containers` (`*` matches regular containers only; init
  containers are matched by name).

The webhook reads the policies with informers and never changes a running pod.
A pod that existed before it was prepared stays as it is until its owner
restarts it; node-agent leaves such pods unbound and reports them as needing a
restart. A pod the webhook does not prepare, selected or not, loses a
`sandbox.kubescape.io/gateway-prepared` annotation its creator set, even next
to the webhook's own init container.

## What it changes

The trust bundle is read from a ConfigMap in the pod's own namespace, named by
`sandboxGateway.trustWebhook.bundleConfigMap` (default `sandbox-gateway-trust`)
with the PEM bundle under `bundleKey` (default `ca.crt`). The operator's
gateway CA writes it every 30 seconds into every namespace an active policy
with an `http` section covers, and into every namespace that already has a
bundle the operator wrote (see `sandbox-gateway-ca.md`). When the bundle of a
selected pod's namespace is missing, or lacks the root the gateway signs with
or, during a rotation, the next root, the webhook writes the current bundle
first, then prepares the pod. So the first sandboxed pod of a namespace is
prepared too. It creates a missing ConfigMap with the label
`sandbox.kubescape.io/gateway-trust-bundle: "true"`, and changes an existing
one only when it has that label. It reads the result from the API server, not
from the cache. The webhook does not write in a dry run or in the operator's
own namespace. When the bundle is still missing or stale after that, or the CA is
not ready yet, the pod is left unprepared and its creator gets an admission
warning.

The webhook also declines, with a warning, a pod that runs on Windows, one
none of whose containers matches the policies' container names, and one that
already uses a name or path the webhook would add: a volume named
`kubescape-sandbox-ca`, `kubescape-sandbox-trust` or `kubescape-sandbox-nssdb`,
a container named `kubescape-sandbox-trust` or `kubescape-sandbox-trust-<n>`,
or a mount at or inside `/etc/kubescape-sandbox-trust` or
`/etc/kubescape-sandbox-ca` on a selected container. Injecting next to those would make a pod the API server
rejects. Those that belong to a forged init container are replaced instead
(see "Failure policy and ordering").

On a prepared pod the webhook adds:

- a ConfigMap volume with the bundle, an `emptyDir`, and an init container
  `kubescape-sandbox-trust` (first among init containers) from
  `sandboxGateway.trustWebhook.initImage`. It runs `sandbox-trust-init build`,
  which writes into `/etc/kubescape-sandbox-trust`:
  - `ca.crt`: the gateway roots;
  - `bundle.pem`: the image's system roots (the Mozilla bundle in
    `/etc/ssl/certs/ca-certificates.crt`) followed by the gateway roots;
  - `truststore.p12`: the same certificates as a PKCS#12 trust store for Java.

  It also copies itself to `/etc/kubescape-sandbox-trust/bin/` for the steps
  below. The `emptyDir` is in memory, so that copy runs even where the node's
  disk is mounted `noexec`. The init container runs as a non-root user with
  no capabilities and a read-only root file system, so it passes the
  restricted Pod Security Standard. It sets no user id: the image's numeric
  user applies (65532 in the operator image), and OpenShift's `restricted-v2`
  SCC can assign one from the namespace's range. If the bundle cannot be read it still writes the
  system roots, and reports a fallback (below).
- on each selected container, the `emptyDir` mounted read-only at
  `/etc/kubescape-sandbox-trust`, and:

  | Runtime | Variable | Value |
  |---|---|---|
  | Node | `NODE_EXTRA_CA_CERTS` | `ca.crt` |
  | Python (`ssl`, requests) | `SSL_CERT_FILE`, `REQUESTS_CA_BUNDLE` | `bundle.pem` |
  | Go, Rust (native-tls, rustls with OS roots) | `SSL_CERT_FILE` | `bundle.pem` |
  | AWS SDKs and CLI | `AWS_CA_BUNDLE` | `bundle.pem` |
  | git built with GnuTLS (Debian, Ubuntu) | `GIT_SSL_CAINFO` | `bundle.pem` |
  | gRPC C-core (Python `grpcio`, used by the Vertex and Google Cloud SDKs) | `GRPC_DEFAULT_SSL_ROOTS_FILE_PATH` | `bundle.pem` |
  | Java | `JAVA_TOOL_OPTIONS` | appends `-Djavax.net.ssl.trustStore=…/truststore.p12 -Djavax.net.ssl.trustStoreType=PKCS12 -Djavax.net.ssl.trustStorePassword=changeit` |

  The trust store password is the conventional public one: the store holds
  certificates only.
- the annotation `sandbox.kubescape.io/gateway-prepared` with the SHA-256
  fingerprints (DER, lower-case hex, sorted, comma separated) of every CA
  certificate in the bundle. node-agent binds only pods that carry it. Any
  value a pod brought itself is overwritten from the bundle on a prepared pod
  (also on a reinvocation), and removed from every pod the webhook leaves
  unprepared: one no policy selects, one whose bundle is missing, stale or
  unreadable, one whose policy cache has not synced, and one the webhook
  declines (above), whatever init container it carries.
- the mesh exclusions for the gateway ports (`gatewayPort`, default 18443, and
  `gatewayHandoffPort`, the listener a new gateway pod takes during a
  blue/green upgrade: opt in, for example 18445; the chart leaves it 0, so the
  webhook adds only the primary port, unless the handoff is on), merged
  into any existing value:
  `traffic.sidecar.istio.io/excludeOutboundPorts` (Istio) and
  `config.linkerd.io/skip-outbound-ports` (Linkerd). For each, when the pod
  has no value the namespace's annotation of the same name is carried over
  first. A pod value hides the mesh-wide default, which the webhook cannot
  see: Istio's mesh-wide `excludeOutboundPorts`, and Linkerd's install-wide
  `proxyInit.ignoreOutboundPorts` (default `4567,4568`). So put every
  mesh-wide exclusion you rely on in the namespace annotation (or the pod's
  own); adding 18443 to the mesh-wide default does not help, because the pod
  value still hides it. A port already covered, by itself, a range or `*`, is
  left as it is. An excluded port is excluded for every destination, not only the gateway's
  address: the mesh no longer captures outbound traffic to that port (18443, and 18445 when
  `gatewayHandoffPort` is set, which the chart does only with the handoff on). The annotations
  are added to every prepared pod, also a copy
  of one prepared before a port was added (see reinvocation below); a pod
  without a mesh ignores them.
- a check in the init container: the webhook passes the annotation's
  fingerprints (`--expect-roots`), and the init container fails if the bundle
  it mounts lacks one of them, so the annotation never lists a root the
  workload does not get. Extra roots are allowed: the bundle sync can add a
  rotation's next root, or keep the previous one, between admission and the
  pod's start. A missing or unreadable bundle is still only a fallback
  (below).

## Values are extended, never replaced

A selected container that sets `NODE_EXTRA_CA_CERTS`, `SSL_CERT_FILE`,
`REQUESTS_CA_BUNDLE`, `AWS_CA_BUNDLE`, `GIT_SSL_CAINFO` or
`GRPC_DEFAULT_SSL_ROOTS_FILE_PATH` (as a value or a reference), uses
`envFrom` (which may set any of them unseen), or names a Java trust store in
`JAVA_TOOL_OPTIONS` gets a copy step: an init container
`kubescape-sandbox-trust-<n>` that runs the container's own image, with its
own `env` and `envFrom`, its volume mounts (read-only, so a trust file from a
ConfigMap or Secret is read) and its user, group and non-root settings
(nothing more: no capabilities, no privilege). It runs the copied
`sandbox-trust-init extend`, so the image needs no shell. For each variable it
writes, into `/etc/kubescape-sandbox-trust/c<n>/`, the file the variable names
followed by the gateway roots; an unset variable gets the shared files. For
Java it reads the trust store `JAVA_TOOL_OPTIONS` names (PKCS#12, JKS or
JCEKS, with its `trustStorePassword`) and writes a PKCS#12 store with its
certificates and the roots. The container's variables then point at its
directory: a variable it set is replaced by one naming the copy, which holds
everything the original file did.

`JAVA_TOOL_OPTIONS` is extended in place when it is a value; when a container
defines it more than once, the last definition, which Kubernetes uses, is the
one changed. When it comes
from a reference, a second definition `$(JAVA_TOOL_OPTIONS) -Djavax…` follows
it; the kubelet expands it from the first. When the container has `envFrom` and
no `JAVA_TOOL_OPTIONS` of its own, the webhook leaves Java alone and warns: a
new variable would hide one `envFrom` may set, and an undefined
`$(JAVA_TOOL_OPTIONS)` would stop the JVM.

A file the copy step cannot read (missing, unreadable, or a trust store it
cannot decode) falls back to the system roots plus the gateway roots, and the
step reports it.

## Chromium

Chromium ignores the variables and reads the NSS store in `$HOME/.pki/nssdb`.
A pod opts in with the annotation `sandbox.kubescape.io/gateway-nss-home` set
to the browser user's home (a clean absolute path). The webhook then mounts an
`emptyDir` at `<home>/.pki/nssdb` in each selected container and adds an init
container `kubescape-sandbox-trust-nss`. The browser is the first selected
regular container (a selected init container is never it; with none the step
is skipped with a warning), and the step runs as its user.

By default the step runs the browser's image: it copies that image's own
store into the `emptyDir`, then imports the roots with the image's `certutil`.
Without `certutil` the store is left as the image had it, and the step
reports it. With `nssInitImage` set, the step runs that image instead, so it
copies the store found at `<home>/.pki/nssdb` in that image (normally none)
and starts from an empty store, not the browser image's. When neither the
browser container nor the pod sets `runAsUser`, that image may run as another
user than the browser, whose files NSS makes `0600`. The step then leaves the
store readable, not writable, by every user in the pod, as a system-wide NSS
store is, and NSS opens it read-only. It does not set `fsGroup`, which would
change the ownership of every volume in the pod. A `key4.db` the step created
holds no key and is made readable too; one copied from an image may hold
private keys, so it stays `0600` and the step reports that the browser may
not open the store (set `runAsUser` on the browser container).

## Fallback reports

Each init container ends with exit code 0 when it falls back, so the pod still
starts, and writes a termination message that starts with `fallback: `. The
webhook labels every prepared pod
`sandbox.kubescape.io/gateway-trust-report: "true"`, because the build step
alone can fall back. The operator watches only
those pods and records one Warning event `SandboxGatewayTrustFallback` on the
pod for each such message. An init container exits non-zero only when it
cannot write its files at all.

## Failure policy and ordering

- The patch uses targeted operations (single annotations and labels, appended
  volumes, mounts and variables, init containers inserted at the front,
  removals by index), so fields of a newer Kubernetes than the operator was
  built with are kept. If a change cannot be expressed that way, the webhook
  logs an error and replaces the whole fields.
- `failurePolicy: Ignore`. If the webhook is down or slow, pods are still
  created; they are simply not prepared, so node-agent does not bind them and
  they keep going direct. With `Fail`, an operator outage would block every pod
  creation the webhook's rules match, cluster-wide. The webhook itself never
  denies a pod.
- `sideEffects: NoneOnDryRun`: the webhook can write the bundle ConfigMap
  (see "What it changes"), never in a dry run.
- The API server calls mutating webhook configurations in name order. The
  mesh annotations must be on the pod before the mesh injector reads them, and
  Istio's injector does not ask to be reinvoked by default. So the chart names
  the configuration `0-…-sandbox-gateway-trust`, which sorts before
  `istio-sidecar-injector*` and `linkerd-proxy-injector-webhook-config`.
- `reinvocationPolicy: IfNeeded`, so the webhook runs again after a later
  webhook changes the pod. A selected pod that already has the webhook's own
  init container is left as it is, except that its prepared annotation is
  rewritten from the bundle and the gateway ports are merged into its mesh
  annotations (a copy of a pod prepared before `gatewayHandoffPort` was set
  gets it). A reinvocation then changes nothing, and a sidecar added later
  gets no trust settings. A copy whose sidecar was injected into the copied
  spec keeps that sidecar's exclusions: recreate it from its owner.
- "Its own" means an init container named `kubescape-sandbox-trust` with the
  configured `initImage`, the webhook's command, whose `--expect-roots` must
  be the current bundle's fingerprints, and no arguments, its two
  mounts, nothing else mounted over the helper's directory, `/etc/kubescape-sandbox-ca`
  or `/etc/kubescape-sandbox-trust`, and the bundle volumes pointing at the
  bundle ConfigMap and an `emptyDir`. Mounts and variables another webhook
  adds are fine. Anything else is a forgery: the pod creator can write an init
  container of that name and the prepared annotation themselves. The webhook
  then treats the pod as unprepared: it removes the annotation and warns, and
  if it can prepare the pod it replaces the forged init container, its
  volumes and their mounts with its own. A webhook that rewrites images (a
  registry mirror) after this one makes the init container look forged on
  reinvocation; set `initImage` to the rewritten name.

## Configuration

`config.json`, under `sandboxGateway.trustWebhook`:

| Key | Default | Meaning |
|---|---|---|
| `bundleConfigMap` | `sandbox-gateway-trust` | ConfigMap with the bundle, in each workload namespace |
| `bundleKey` | `ca.crt` | Key of the PEM bundle in it |
| `initImage` | (none, required) | Image with `/usr/bin/sandbox-trust-init` and the system roots; the chart sets the operator image |
| `nssInitImage` | (empty) | Image with `certutil` for the Chromium step; empty uses the browser container's image, which also keeps that image's own NSS store |
| `gatewayPort` | `18443` | Gateway listener port excluded from mesh sidecars |
| `gatewayHandoffPort` | `0` | The gateway's upgrade listener port, also excluded (0: none). Opt in, for example 18445: the chart sets it only with the handoff on. A value equal to `gatewayPort` or out of range is logged and ignored, and the webhook still serves. The operator reads it once at start, so restart the operator after changing it and check it serves the new value before the next step. Meshed pods admitted before that lack the exclusion: recreate them (a rollout restart of their owner; a container restart does not run admission again) after the operator restart and before a gateway upgrade moves the redirect to this port |

RBAC the operator needs: get, list and watch on `sandboxpolicies` and
`clustersandboxpolicies` (`kubescape.io`), on namespaces and on pods, and on
ConfigMaps restricted to the bundle's name (the operator lists them with a
`metadata.name` field selector, which RBAC authorizes by name); update on that
name and create on ConfigMaps (the bundle sync and the webhook); create on events.

## Testing

- Unit: `go test ./sandboxgateway/...` covers each runtime's variable, the
  copy step for each kind of existing value, the Chromium step, selection,
  reinvocation, the mesh merge, the fingerprint, the patch the handler returns,
  the fallback events, and `extend` against JKS and PKCS#12 stores made by
  `keytool` from JDK 8 and 21 (`sandboxgateway/trustinit/testdata`).
  `TestSandboxLabelSelectsThePod` covers selection by the sandbox label, the
  bundle the webhook writes, and the pods the label does not prepare.
  `TestSandboxLabelRefreshesOnlyManagedBundles` covers the refresh of a stale
  bundle and a ConfigMap the operator did not write.
- Integration: `go test -tags=integration ./sandboxgateway/trustwebhook/` runs
  k3s with the chart's RBAC, a stand-in Istio injector and the real
  `sandbox-trust-init` image. It checks that a prepared pod's container finds
  the gateway root in `SSL_CERT_FILE` and a trust store, that the injector sees
  the exclusion with the shipped configuration name and misses it with a name
  that sorts after its own, and that unselected pods and pods created before
  their policy are left unchanged. The handler is wired as in `main.go`: in a
  namespace without the bundle, a pod that an `http` policy selects and a pod
  with only the sandbox label are prepared, after the webhook writes the bundle
  as the operator under the chart's RBAC (update on the bundle's name, create on
  ConfigMaps).
  It checks that a reinvocation returns no warning, and that a pod with a
  forged init container and annotation gets the webhook's own and starts
  with the gateway root.
  A second pod checks that the copy step keeps an image's own roots, that a
  referenced `JAVA_TOOL_OPTIONS` is expanded, that `certutil` imports the root
  for Chromium, and that a container whose image has no shell starts, its
  copy step falls back, and the operator records the event.
