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

A pod is prepared at creation when an active `SandboxPolicy` (same namespace)
or `ClusterSandboxPolicy` (by namespace selector) with an `http` section selects
it: `spec.mode` is not `off`, the pod selector matches, and at least one of the
pod's containers matches `spec.containers` (`*` matches regular containers
only; init containers are matched by name). The webhook reads the policies with
informers and never changes a running pod. A pod that existed before its policy
stays as it is until its owner restarts it; node-agent leaves such pods unbound
and reports them as needing a restart.

## What it changes

The trust bundle is read from a ConfigMap in the pod's own namespace, named by
`sandboxGateway.trustWebhook.bundleConfigMap` (default `sandbox-gateway-trust`)
with the PEM bundle under `bundleKey` (default `ca.crt`). The webhook does not
create that ConfigMap; when it is missing, the pod is left unprepared and its
creator gets an admission warning.

On a prepared pod the webhook adds:

- a ConfigMap volume with the bundle, an `emptyDir`, and an init container
  `kubescape-sandbox-trust` (first among init containers) from
  `sandboxGateway.trustWebhook.initImage`. It runs `sandbox-trust-init build`,
  which writes into `/etc/kubescape-sandbox-trust`:
  - `ca.crt`: the gateway roots;
  - `bundle.pem`: the image's system roots (the Mozilla bundle in
    `/etc/ssl/certs/ca-certificates.crt`) followed by the gateway roots;
  - `truststore.p12`: the same certificates as a PKCS#12 trust store for Java.

  The init container runs as uid 65532 with no capabilities and a read-only
  root file system, so it passes the restricted Pod Security Standard. If the
  bundle cannot be read it still writes the system roots, and says so in its
  termination message.
- on each selected container, the `emptyDir` mounted read-only at
  `/etc/kubescape-sandbox-trust`, and:

  | Runtime | Variable | Value |
  |---|---|---|
  | Node | `NODE_EXTRA_CA_CERTS` | `ca.crt` |
  | Python (`ssl`, requests) | `SSL_CERT_FILE`, `REQUESTS_CA_BUNDLE` | `bundle.pem` |
  | Go, Rust (native-tls, rustls with OS roots) | `SSL_CERT_FILE` | `bundle.pem` |
  | AWS SDKs and CLI | `AWS_CA_BUNDLE` | `bundle.pem` |
  | Java | `JAVA_TOOL_OPTIONS` | appends `-Djavax.net.ssl.trustStore=…/truststore.p12 -Djavax.net.ssl.trustStoreType=PKCS12 -Djavax.net.ssl.trustStorePassword=changeit` |

  The trust store password is the conventional public one: the store holds
  certificates only.
- the annotation `sandbox.kubescape.io/gateway-prepared` with the SHA-256
  fingerprints (DER, lower-case hex, sorted, comma separated) of every CA
  certificate in the bundle. node-agent binds only pods that carry it. Any
  value a pod brought itself is overwritten on a prepared pod and removed from
  a selected pod the webhook could not prepare.
- the mesh exclusions for the gateway port (`gatewayPort`, default 18443),
  merged into any existing value:
  `traffic.sidecar.istio.io/excludeOutboundPorts` (Istio) and
  `config.linkerd.io/skip-outbound-ports` (Linkerd). Linkerd lets a pod value
  hide the namespace's, so when the pod has none the namespace's value is
  carried over first. A port already covered, by itself, a range or `*`, is
  left as it is. The annotations are added to every prepared pod; a pod
  without a mesh ignores them.

## Values are extended, never replaced

A container that already sets `NODE_EXTRA_CA_CERTS`, `SSL_CERT_FILE`,
`REQUESTS_CA_BUNDLE` or `AWS_CA_BUNDLE`, sets its own Java trust store in
`JAVA_TOOL_OPTIONS`, takes `JAVA_TOOL_OPTIONS` from a reference, or uses
`envFrom` (which may set any of them unseen) keeps its settings, and the pod is
left unprepared with an admission warning: node-agent then leaves it unbound and
its traffic goes direct. An existing plain `JAVA_TOOL_OPTIONS` without a trust
store is extended in place.

## Failure policy and ordering

- `failurePolicy: Ignore`. If the webhook is down or slow, pods are still
  created; they are simply not prepared, so node-agent does not bind them and
  they keep going direct. With `Fail`, an operator outage would block every pod
  creation the webhook's rules match, cluster-wide. The webhook itself never
  denies a pod.
- The API server calls mutating webhook configurations in name order. The
  mesh annotations must be on the pod before the mesh injector reads them, and
  Istio's injector does not ask to be reinvoked by default. So the chart names
  the configuration `0-…-sandbox-gateway-trust`, which sorts before
  `istio-sidecar-injector*` and `linkerd-proxy-injector-webhook-config`.
- `reinvocationPolicy: IfNeeded`, so the webhook runs again after a later
  webhook changes the pod. A pod that already has the init container is left
  as it is, so a reinvocation changes nothing and a sidecar added later gets no
  trust settings.
- Istio's mesh-wide `excludeOutboundPorts` default is hidden by any pod
  annotation, and the webhook cannot see it; add 18443 to that default too if
  you set one.

## Configuration

`config.json`, under `sandboxGateway.trustWebhook`:

| Key | Default | Meaning |
|---|---|---|
| `bundleConfigMap` | `sandbox-gateway-trust` | ConfigMap with the bundle, in each workload namespace |
| `bundleKey` | `ca.crt` | Key of the PEM bundle in it |
| `initImage` | (none, required) | Image with `/usr/bin/sandbox-trust-init` and the system roots; the chart sets the operator image |
| `gatewayPort` | `18443` | Gateway listener port excluded from mesh sidecars |

RBAC the operator needs: get, list and watch on `sandboxpolicies` and
`clustersandboxpolicies` (`kubescape.io`) and on namespaces, and on ConfigMaps
restricted to the bundle's name (the operator lists them with a `metadata.name`
field selector, which RBAC authorizes by name).

## Testing

- Unit: `go test ./sandboxgateway/...` covers each runtime's variable, the
  extend-never-replace cases, selection, reinvocation, the mesh merge, the
  fingerprint and the patch the handler returns.
- Integration: `go test -tags=integration ./sandboxgateway/trustwebhook/` runs
  k3s with the chart's RBAC, a stand-in Istio injector and the real
  `sandbox-trust-init` image. It checks that a prepared pod's container finds
  the gateway root in `SSL_CERT_FILE` and a trust store, that the injector sees
  the exclusion with the shipped configuration name and misses it with a name
  that sorts after its own, and that unselected pods, pods in a namespace
  without the bundle and pods created before their policy are left unchanged.
