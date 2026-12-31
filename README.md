# Kubescape Operator

[![OpenSSF Scorecard](https://api.securityscorecards.dev/projects/github.com/kubescape/operator/badge)](https://securityscorecards.dev/viewer/?uri=github.com/kubescape/operator)
[![CNCF Incubating](https://img.shields.io/badge/CNCF-Incubating-blue.svg)](https://www.cncf.io/projects/kubescape/)
[![License](https://img.shields.io/badge/License-Apache%202.0-blue.svg)](https://opensource.org/licenses/Apache-2.0)
[![Go Report Card](https://goreportcard.com/badge/github.com/kubescape/operator)](https://goreportcard.com/report/github.com/kubescape/operator)

The **Kubescape Operator** is the central orchestration engine for [Kubescape](https://kubescape.io)'s in-cluster components. It coordinates security scanning operations, manages scheduled tasks, and provides a REST API for triggering actions across your Kubernetes cluster.

---

## Table of Contents

- [Why Use the Operator?](#why-use-the-operator)
- [Architecture](#architecture)
- [Quick Start](#quick-start)
- [Installation](#installation)
  - [Using Helm (Recommended)](#using-helm-recommended)
  - [Running Locally for Development](#running-locally-for-development)
- [Configuration](#configuration)
  - [Configuration Files](#configuration-files)
  - [Environment Variables](#environment-variables)
  - [Configuration Defaults](#configuration-defaults)
- [API Documentation](#api-documentation)
- [API Examples](#api-examples)
  - [Kubescape Configuration Scans](#kubescape-configuration-scans)
  - [Vulnerability Scans](#vulnerability-scans)
  - [Registry Scans](#registry-scans)
- [Private Registry Authentication](#private-registry-authentication)
- [Features](#features)
  - [Continuous Scanning](#continuous-scanning)
  - [Admission Controller](#admission-controller)
  - [SBOM Export to Dependency-Track](#sbom-export-to-dependency-track)
- [Development](#development)
  - [Building from Source](#building-from-source)
  - [VS Code Configuration](#vs-code-configuration)
- [Troubleshooting](#troubleshooting)
- [Contributing](#contributing)
- [License](#license)
- [Contributors](#contributors)

---

## Why Use the Operator?

The Kubescape Operator provides:

- 🔄 **Centralized Orchestration** - Single control plane for all Kubescape in-cluster security operations
- 🕐 **Scheduled Scanning** - CronJob-based recurring security and vulnerability scans
- 🔍 **Continuous Monitoring** - Real-time detection of configuration changes with automatic rescanning
- 🛡️ **Admission Control** - Validate workloads against security policies before deployment
- 📡 **REST API** - Programmatic access to trigger scans and manage security operations
- 🔗 **Component Integration** - Seamlessly coordinates Kubescape, Kubevuln, and other in-cluster components

---

## Architecture

```
┌─────────────────────────────────────────────────────────────────────────────┐
│                              Kubernetes Cluster                              │
├─────────────────────────────────────────────────────────────────────────────┤
│                                                                              │
│   ┌──────────────────────────────────────────────────────────────────────┐  │
│   │                        kubescape namespace                            │  │
│   │                                                                       │  │
│   │  ┌─────────────┐     REST API      ┌─────────────────────────────┐   │  │
│   │  │   Client    │ ─────────────────▶│       OPERATOR              │   │  │
│   │  │  (kubectl,  │    :4002          │                             │   │  │
│   │  │   curl)     │                   │  • Command Processing       │   │  │
│   │  └─────────────┘                   │  • CronJob Management       │   │  │
│   │                                    │  • Continuous Scanning      │   │  │
│   │                                    │  • Admission Controller     │   │  │
│   │                                    └──────────┬──────────────────┘   │  │
│   │                                               │                       │  │
│   │                    ┌──────────────────────────┼──────────────────┐   │  │
│   │                    │                          │                  │   │  │
│   │                    ▼                          ▼                  ▼   │  │
│   │           ┌────────────────┐      ┌────────────────┐    ┌──────────┐│  │
│   │           │   Kubescape    │      │    Kubevuln    │    │ Storage  ││  │
│   │           │                │      │                │    │          ││  │
│   │           │ Config Scans   │      │ Vuln Scans     │    │ Results  ││  │
│   │           └────────────────┘      └────────────────┘    └──────────┘│  │
│   │                                                                       │  │
│   └──────────────────────────────────────────────────────────────────────┘  │
│                                                                              │
└─────────────────────────────────────────────────────────────────────────────┘
```

---

## Quick Start

Get Kubescape with the Operator running in under 5 minutes:

```bash
# 1. Add the Kubescape Helm repository
helm repo add kubescape https://kubescape.github.io/helm-charts/
helm repo update

# 2. Install Kubescape with all components
helm upgrade --install kubescape kubescape/kubescape-operator \
  -n kubescape --create-namespace \
  --set clusterName="my-cluster"

# 3. Verify the Operator is running
kubectl get pods -n kubescape -l app.kubernetes.io/name=operator

# 4. Trigger a configuration scan via port-forward
kubectl port-forward -n kubescape svc/operator 4002:4002 &

curl -X POST http://localhost:4002/v1/triggerAction \
  -H 'Content-Type: application/json' \
  -d '{
    "commands": [{
      "commandName": "kubescapeScan",
      "args": {
        "scanV1": {
          "submit": true
        }
      }
    }]
  }'
```

**Expected output:**
```json
{"commands":[{"commandName":"kubescapeScan",...}]}
```

---

## Installation

### Using Helm (Recommended)

The Kubescape Operator is deployed as part of the Kubescape Helm chart. Visit the [Kubescape Helm Charts repository](https://github.com/kubescape/helm-charts/) for detailed installation options.

```bash
# Basic installation
helm upgrade --install kubescape kubescape/kubescape-operator \
  -n kubescape --create-namespace \
  --set clusterName="my-cluster"

# With cloud connection (for Kubescape Cloud users)
helm upgrade --install kubescape kubescape/kubescape-operator \
  -n kubescape --create-namespace \
  --set clusterName="my-cluster" \
  --set account="your-account-id" \
  --set accessKey="your-access-key"
```

### Running Locally for Development

For development or testing, you can run the Operator locally:

#### Prerequisites
- A running Kubernetes cluster (minikube, kind, etc.)
- `kubectl` configured to access your cluster
- Go 1.24+ installed

#### Steps

1. **Install Kubescape in-cluster components:**
   ```bash
   helm upgrade --install kubescape kubescape/kubescape-operator \
     -n kubescape --create-namespace \
     --set operator.enabled=false  # We'll run it locally
   ```

2. **Port-forward the required services:**
   ```bash
   kubectl port-forward -n kubescape service/kubescape 8080:8080 &
   kubectl port-forward -n kubescape service/kubevuln 8081:8080 &
   ```

3. **Create configuration files** (see [Configuration Files](#configuration-files) section)

4. **Build and run:**
   ```bash
   go build -o operator .
   ./operator
   ```

---

## Configuration

### Configuration Files

The Operator reads configuration from `/etc/config/`. When running locally, set the `CONFIG` environment variable to point to your config directory.

<details>
<summary><b>/etc/config/clusterData.json</b> - Cluster connection settings</summary>

```json
{
  "gatewayWebsocketURL": "",
  "gatewayRestURL": "",
  "kubevulnURL": "127.0.0.1:8081",
  "kubescapeURL": "127.0.0.1:8080",
  "accountID": "your-account-id",
  "clusterName": "my-cluster"
}
```
</details>

<details>
<summary><b>/etc/config/config.json</b> - Operator settings</summary>

```json
{
  "namespace": "kubescape",
  "port": "4002",
  "bindAddress": "",
  "cleanupDelay": 600000000000,
  "workerConcurrency": 3,
  "triggerSecurityFramework": false,
  "matchingRulesFilename": "/etc/config/matchingRules.json",
  "excludeNamespaces": "kube-system,kubescape",
  "excludeNamespacesRegex": "",
  "includeNamespaces": "",
  "includeNamespacesRegex": ""
}
```
</details>

<details>
<summary><b>/etc/config/capabilities.json</b> - Feature toggles</summary>

```json
{
  "capabilities": {
    "configurationScan": "enable",
    "continuousScan": "disable",
    "nodeScan": "enable",
    "vulnerabilityScan": "enable",
    "relevancy": "enable",
    "networkGenerator": "disable",
    "runtimeObservability": "disable",
    "nodeSbomGeneration": "disable",
    "seccomp": "disable",
    "otel": "enable",
    "admissionController": "disable",
    "sbomExport": "disable"
  },
  "components": {
    "operator": { "enabled": true },
    "kubescape": { "enabled": true },
    "kubescapeScheduler": { "enabled": true },
    "kubevuln": { "enabled": true },
    "kubevulnScheduler": { "enabled": true },
    "nodeAgent": { "enabled": true },
    "hostScanner": { "enabled": true },
    "storage": { "enabled": true },
    "otelCollector": { "enabled": true },
    "serviceDiscovery": { "enabled": true }
  },
  "configurations": {
    "persistence": "enable",
    "server": {
      "account": null,
      "discoveryUrl": "https://api.kubescape.io"
    }
  }
}
```
</details>

<details>
<summary><b>/etc/config/matchingRules.json</b> - Continuous scanning filters (optional)</summary>

```json
{
  "match": [
    {
      "apiGroups": ["apps"],
      "apiVersions": ["v1"],
      "resources": ["deployments", "daemonsets", "statefulsets"]
    },
    {
      "apiGroups": [""],
      "apiVersions": ["v1"],
      "resources": ["pods"]
    }
  ],
  "namespaces": ["default", "production"]
}
```
</details>

### Environment Variables

| Variable | Description | Default |
|----------|-------------|---------|
| `CONFIG` | Path to cluster configuration file | `/etc/config/clusterData.json` |
| `SERVICES` | Path to services configuration file | `/etc/config/services.json` |
| `OTEL_COLLECTOR_SVC` | Legacy operational OTLP endpoint alias; see [telemetry configuration and discovery](docs/telemetry.md) | *not set* |
| `RELEASE` | Image version for logging | *set at build time* |
| `NODE_NAME` | Kubernetes node name (from downward API) | *set by Kubernetes* |
| `KS_SKIP_UPDATE_CHECK` | Set to `true` on the Operator container to suppress its daily report | *not set* |
| `KS_API_TOKEN_FILE` | Projected service-account token sent as `Authorization: Bearer` to kubescape, kubevuln and the synchronizer; no header is sent when the file is missing | `/var/run/secrets/kubescape.io/api-token/token` |
| `KS_API_AUDIENCE` | Token audience the trigger API accepts | `kubescape.io` |
| `KS_API_AUTH_DISABLED` | `true` disables authentication on the trigger API (tests and special deployments only) | unset |
| `POD_NAMESPACE` | Namespace used for RBAC checks on the trigger API; required unless auth is disabled | *set by the chart* |

### Configuration Defaults

| Setting | Default Value | Description |
|---------|---------------|-------------|
| `namespace` | `kubescape` | Namespace for Kubescape components |
| `port` | `4002` | REST API port |
| `bindAddress` | `""` | Address the REST API listens on; empty binds every interface. `127.0.0.1` keeps `kubescape operator` working, since the CLI port-forwards to the pod, while nothing on the pod network can reach `/v1/triggerAction` |
| `cleanupDelay` | `10m` | Interval for cleanup routines |
| `workerConcurrency` | `3` | Number of concurrent workers |
| `triggerSecurityFramework` | `false` | Trigger security framework on startup |
| `eventDeduplicationInterval` | `2m` | Interval to deduplicate continuous scan events |
| `podScanGuardTime` | `1h` | Minimum pod age before scanning (for orphan pods) |
| `containerProfileRescanInterval` | `1h` | Minimum time between relevancy scans of the same ContainerProfile while its status and completion are unchanged (`0` scans on every update) |
| `registryScanningSkipTlsVerify` | `false` | Skip TLS verification for registry scanning |
| `registryScanningInsecure` | `false` | Allow insecure registry connections |
| `includeNamespaces` | `""` | Comma-separated string or array of exact namespaces to include |
| `includeNamespacesRegex` | `""` | Comma-separated string or array of RE2 regex patterns for namespaces to include |
| `excludeNamespaces` | `"kube-system,kubescape"` | Comma-separated string or array of exact namespaces to exclude |
| `excludeControls` | `[]` | Control IDs or legacy CIS section numbers omitted from operator posture scans |
| `excludeNamespacesRegex` | `""` | Comma-separated string or array of RE2 regex patterns for namespaces to exclude |
| `namespaceFilterConfigMapName` | `""` | Optional ConfigMap name in the operator namespace for live namespace filtering |
| `sbomExport.resyncInterval` | `1h` | How often the [SBOM export](docs/features/sbom-export.md) compares every running image with Dependency-Track |
| `sbomExport.maxSBOMSize` | `10485760` | Largest SBOM, in bytes, the SBOM export converts; the operator needs about nine times this in memory, see [SBOM size](docs/features/sbom-export.md#sbom-size) |
| `sbomExport.dependencyTrack.url` | `""` | Dependency-Track API server the SBOM export sends to |
| `sbomExport.dependencyTrack.apiKeyFile` | `/etc/sbom-export/api-key` | File holding the Dependency-Track API key, read on every request |
| `sbomExport.dependencyTrack.rootProject` | `{{ .Cluster }}` | Root project, where created parents go; see [changing the layout](docs/features/sbom-export.md#changing-the-layout) |
| `sbomExport.dependencyTrack.project` | `{{ .Cluster }}/{{ .Namespace }}/{{ .Repository }}` : `{{ .Tag }}`, parent `{{ .Cluster }}/{{ .Namespace }}` | Where each image goes; namespaces can override it with `kubescape.io/dtrack-*` annotations |

### Exclude controls from posture scans

Set `excludeControls` in the operator's `config.json` to a list of control IDs
(or legacy CIS section numbers):

```json
{"excludeControls": ["C-0069", "C-0070"]}
```

The operator forwards these settings for explicit, scheduled, and continuous
scans, including resource deletion scans. Individual `scanV1` requests can add
`excludeControls`; the installation and request lists are combined. An empty
request list does not clear installation settings. Whitespace is trimmed and
duplicates are removed without regard to case, including scheduled replays.
Stored jobs retain only request-specific exclusions; installation settings are
applied when they run. Restart the operator after changing its config file.
Blank identifiers and values other than a list of strings are rejected.

A scanner supporting this field applies the existing `--exclude-controls`
filter before evaluating controls and computing compliance scores. Excluding a
control narrows the assessment scope; it does not assert that the check passed.
Omitting the installation setting leaves existing behavior unchanged.

Compatibility: external implementations of `config.IConfig` must also provide
`ExcludeControls() []string`. Returning `nil` or an empty slice keeps scans
without installation-level exclusions.

### Namespace Filtering (Exact & Regex)

The Operator supports filtering namespaces using exact names (`includeNamespaces`, `excludeNamespaces`) and RE2 regular expressions (`includeNamespacesRegex`, `excludeNamespacesRegex`):

- **Precedence (Allow-List)**: If either `includeNamespaces` or `includeNamespacesRegex` is configured, inclusion mode is active. Only namespaces matching an exact entry in `includeNamespaces` OR a regex in `includeNamespacesRegex` will be processed. All other namespaces are skipped, and `excludeNamespaces` / `excludeNamespacesRegex` are ignored.
- **Exclusion (Deny-List)**: When no inclusion rules are set, any namespace matching an exact entry in `excludeNamespaces` OR a regex in `excludeNamespacesRegex` will be skipped.
- **Anchoring & Blast Radius**:
  > [!WARNING]
  > Unanchored regex patterns match as substrings anywhere within the namespace name.
  > For example, an unanchored pattern `team-` matches `team-prod`, `team-staging`, and `my-team-dev`.
  > To match exact prefixes, suffixes, or full namespace names, anchor the patterns using `^` and `$`, such as `^team-.*-prod$`.
- **RE2 Limitations**: Patterns use Go's standard `regexp` engine (RE2), which runs in guaranteed linear time (immune to ReDoS). Features like backreferences (`\1`), lookaheads (`(?=...)`), and lookbehinds (`(?<=...)`) are not supported. Invalid patterns fail fast with a clear error when configuration is loaded.
- **Commas in Patterns**: If a regex pattern contains commas (for example, quantifiers like `{1,3}` or character classes like `[a,b]`), provide the configuration as a JSON array (`["^team-[a,b]-.*$"]`) rather than a comma-separated string to prevent splitting.

### Live namespace filtering

To enable live updates, set `"namespaceFilterConfigMapName": "namespace-filters"`
in the operator's startup `config.json`. An empty name keeps startup-only filtering
and requires no additional permissions. Enabling this option initially requires
deploying the updated operator configuration; subsequent filter edits do not.

Create the ConfigMap in the same namespace as the operator (`kubescape` below):

```yaml
apiVersion: v1
kind: ConfigMap
metadata:
  name: namespace-filters
  namespace: kubescape
data:
  namespaceFilters.json: |
    {
      "includeNamespaces": [],
      "excludeNamespaces": ["kube-system", "kubescape"],
      "includeNamespacesRegex": [],
      "excludeNamespacesRegex": []
    }
```

Grant the operator service account permission to list and watch this ConfigMap.
The watcher includes a `metadata.name` field selector, allowing a Role restricted
to this resource name. Replace the service account name below with the one used
by your operator Deployment.

```yaml
apiVersion: rbac.authorization.k8s.io/v1
kind: Role
metadata:
  name: operator-namespace-filters
  namespace: kubescape
rules:
  - apiGroups: [""]
    resources: ["configmaps"]
    resourceNames: ["namespace-filters"]
    verbs: ["list", "watch"]
---
apiVersion: rbac.authorization.k8s.io/v1
kind: RoleBinding
metadata:
  name: operator-namespace-filters
  namespace: kubescape
subjects:
  - kind: ServiceAccount
    name: operator
    namespace: kubescape
roleRef:
  apiGroup: rbac.authorization.k8s.io
  kind: Role
  name: operator-namespace-filters
```

Edit `namespaceFilters.json` with `kubectl -n kubescape edit configmap namespace-filters`.
Each valid document replaces all namespace filters together. `includeNamespaces`
and `excludeNamespaces` are required; omitted regex fields become empty lists.
Values accept comma-separated strings or arrays of strings. Empty lists allow
all namespaces, and inclusion rules still take precedence over exclusions.
Malformed JSON, unknown fields, wrong value types (including `null`), and invalid
regex are rejected without changing the active rules. Other operator settings
remain startup-only.

When enabled, the operator waits for the first valid document before starting
scan processing or reporting ready. Missing data and API/RBAC failures leave it
waiting; correct the ConfigMap or permissions to let startup continue. After a
valid document has loaded, invalid updates, ConfigMap deletion, or API outages
retain the last valid rules. The informer reconnects automatically and accepts
valid updates or a recreated ConfigMap. Applied changes are logged as
`namespace filters updated`.

Updates affect subsequent namespace checks and queued work when it is processed.
They do not cancel dispatched scans, trigger rescans of existing workloads, clear
deduplication state, or delete existing results. Newly allowed namespaces become
eligible on their next event or request, subject to existing deduplication.
Findings and remediation paths that already use the operator's namespace filter
also see the new rules. SBOM scan dispatch checks the resolved workload namespace,
not the namespace where an SBOM is stored.

This uses the Kubernetes API directly, so it does not depend on ConfigMap volume
refresh or the chart's existing `subPath` mounts. Helm wiring and live filtering
inside other components are separate changes: this feature only partially
addresses [helm-charts#664](https://github.com/kubescape/helm-charts/issues/664).
Cluster-wide requests forwarded to downstream scanners and registry-only scans
retain their existing behavior.

#### Smoke test in a test cluster

1. Create the ConfigMap and RBAC above, and start an operator built with this
   feature and `namespaceFilterConfigMapName` configured. Record its pod UID and
   restart count with `kubectl -n kubescape get pod <operator-pod> -o json`.
2. Create a workload in `payments` and trigger the relevant scan event/request.
   Confirm the operator dispatches the scan.
3. Add `payments` to `excludeNamespaces`, leaving inclusion lists empty. Wait for
   the applied-update log, then generate a new workload event/request and confirm
   no scan is dispatched for it.
4. Remove `payments` and generate a fresh event/request (use a new workload to
   avoid deduplication). Confirm scanning resumes.
5. Submit an invalid regex and confirm the rejection log and unchanged filtering.
   Restore valid JSON. Check that the operator pod UID and restart count match
   step 1 throughout these edits.

---

## API Documentation

The Operator provides an HTTP REST API on port `4002` (configurable).

Interactive API documentation is available at:

| UI | Endpoint |
|----|----------|
| SwaggerUI | `/openapi/v2/swaggerui` |
| RapiDoc | `/openapi/v2/rapi` |
| Redoc | `/openapi/v2/docs` |

Access via port-forward:
```bash
kubectl port-forward -n kubescape svc/operator 4002:4002
# Then open: http://localhost:4002/openapi/v2/swaggerui
```

---

## API Examples

All examples assume you have port-forwarded the Operator:
```bash
kubectl port-forward -n kubescape svc/operator 4002:4002 &
```

### Kubescape Configuration Scans

#### Trigger a Kubescape scan (all frameworks)

```bash
curl -X POST http://localhost:4002/v1/triggerAction \
  -H 'Content-Type: application/json' \
  -d '{
    "commands": [{
      "commandName": "kubescapeScan",
      "args": {
        "scanV1": {
          "submit": true
        }
      }
    }]
  }'
```

#### Trigger a scan for specific frameworks

```bash
curl -X POST http://localhost:4002/v1/triggerAction \
  -H 'Content-Type: application/json' \
  -d '{
    "commands": [{
      "commandName": "kubescapeScan",
      "args": {
        "scanV1": {
          "submit": true,
          "targetType": "framework",
          "targetNames": ["nsa", "mitre"]
        }
      }
    }]
  }'
```

#### Create a scheduled Kubescape scan (CronJob)

```bash
curl -X POST http://localhost:4002/v1/triggerAction \
  -H 'Content-Type: application/json' \
  -d '{
    "commands": [{
      "commandName": "setKubescapeCronJob",
      "args": {
        "kubescapeJobParams": {
          "cronTabSchedule": "0 0 * * *"
        },
        "scanV1": {
          "submit": true,
          "targetType": "framework",
          "targetNames": ["nsa"]
        }
      }
    }]
  }'
```

#### Update a scheduled Kubescape scan

```bash
curl -X POST http://localhost:4002/v1/triggerAction \
  -H 'Content-Type: application/json' \
  -d '{
    "commands": [{
      "commandName": "updateKubescapeCronJob",
      "args": {
        "kubescapeJobParams": {
          "cronTabSchedule": "0 6 * * *",
          "name": "kubescape-scheduler"
        }
      }
    }]
  }'
```

#### Delete a scheduled Kubescape scan

```bash
curl -X POST http://localhost:4002/v1/triggerAction \
  -H 'Content-Type: application/json' \
  -d '{
    "commands": [{
      "commandName": "deleteKubescapeCronJob",
      "args": {
        "kubescapeJobParams": {
          "name": "kubescape-scheduler"
        }
      }
    }]
  }'
```

### Vulnerability Scans

#### Trigger an image vulnerability scan

```bash
curl -X POST http://localhost:4002/v1/triggerAction \
  -H 'Content-Type: application/json' \
  -d '{
    "commands": [{
      "commandName": "scan",
      "wlid": "wlid://cluster-my-cluster/namespace-default/deployment-nginx"
    }]
  }'
```

#### Create a scheduled vulnerability scan (CronJob)

```bash
curl -X POST http://localhost:4002/v1/triggerAction \
  -H 'Content-Type: application/json' \
  -d '{
    "commands": [{
      "commandName": "setVulnScanCronJob",
      "wlid": "wlid://cluster-my-cluster/namespace-default",
      "args": {
        "jobParams": {
          "cronTabSchedule": "0 2 * * *"
        }
      }
    }]
  }'
```

#### Update a scheduled vulnerability scan

```bash
curl -X POST http://localhost:4002/v1/triggerAction \
  -H 'Content-Type: application/json' \
  -d '{
    "commands": [{
      "commandName": "updateVulnScanCronJob",
      "args": {
        "jobParams": {
          "cronTabSchedule": "0 4 * * *",
          "name": "vuln-scan-scheduled-123456789"
        }
      }
    }]
  }'
```

#### Delete a scheduled vulnerability scan

```bash
curl -X POST http://localhost:4002/v1/triggerAction \
  -H 'Content-Type: application/json' \
  -d '{
    "commands": [{
      "commandName": "deleteVulnScanCronJob",
      "args": {
        "jobParams": {
          "name": "vuln-scan-scheduled-123456789"
        }
      }
    }]
  }'
```

### Registry Scans

#### Scan a container registry

```bash
curl -X POST http://localhost:4002/v1/triggerAction \
  -H 'Content-Type: application/json' \
  -d '{
    "commands": [{
      "commandName": "scanRegistry",
      "args": {
        "registryInfo-v1": {
          "registryName": "ghcr.io/kubescape",
          "registryProvider": "ghcr.io",
          "depth": 1,
          "kind": "ghcr.io",
          "isHTTPS": true,
          "skipTLSVerify": false,
          "authMethod": {
            "type": "public"
          }
        }
      }
    }]
  }'
```

#### Create a scheduled registry scan (CronJob)

```bash
curl -X POST http://localhost:4002/v1/triggerAction \
  -H 'Content-Type: application/json' \
  -d '{
    "commands": [{
      "commandName": "setRegistryScanCronJob",
      "args": {
        "jobParams": {
          "cronTabSchedule": "0 0 * * *"
        },
        "registryInfo-v1": {
          "registryName": "ghcr.io/kubescape",
          "registryProvider": "ghcr.io",
          "depth": 1,
          "kind": "ghcr.io",
          "isHTTPS": true,
          "skipTLSVerify": false,
          "authMethod": {
            "type": "public"
          }
        }
      }
    }]
  }'
```

---

#### Recovering a failed registry update

For the `CreateRegistry` and `UpdateRegistry` OperatorCommands, check
`status.error` when `status.completed` is true. Completion means the attempt
ended. A failed update can leave some resources changed.

Before touching the registry, the operator records `status.started` against
the command's resource version. A rejected status write stops that attempt.
A restart skips an already started create or update even when its final
status was lost. If an interrupted command stays incomplete, check the logs
and resources before sending fresh settings. A command that never recorded
a start can still be picked up on restart. Retire any such obsolete commands
before submitting a replacement.

The operator prepares the desired objects, suspends any existing CronJob, then
writes the Secret and request ConfigMap in order. Only after both writes
succeed can a create start its immediate Job. The final step applies the
requested schedule or deletes the old CronJob if the frequency is empty.
A template lookup failure leaves the current schedule alone. A later error
can leave it suspended. Jobs already started can still run.

1. Check the error and correct the cause, such as a missing template or denied
   write. After a timeout, inspect the resources because a write may have reached
   the API server.
2. Submit a **new** `UpdateRegistry` command with the latest complete settings
   for that resource name, including credentials, repositories and frequency.
   Use an empty frequency to clear the schedule. The operator reapplies both
   inputs and uses the template's suspension setting (active by default).
3. Check the new command's status and the resulting schedule. Serialize updates
   for a registry. The operator does not queue a retry of a completed failure or
   compare versions of caller-supplied commands. Resending an old body can
   overwrite a newer configuration.

An update does not launch another immediate scan. Resuming a CronJob can
trigger a missed run. Clearing the schedule keeps background deletion of its
owned Jobs, so Kubernetes can cancel a running scheduled scan. Orphaning those
Jobs would remove the CronJob's history cleanup. The separately created
immediate Job is independent of the schedule.

Before rolling back the operator, recover interrupted updates and retire old
commands. An older version may replay them or leave a temporary suspension
in place after a successful update. After rollback, inspect the registry
CronJob's `spec.schedule` and `spec.suspend` along with both inputs. If the
inputs and schedule are current and the template calls for an active schedule,
set `spec.suspend` to `false` on that CronJob and verify the next run. Keep
intentional suspensions in place.

## Private Registry Authentication

To scan images from private container registries, create a Kubernetes Secret with your credentials.

### Step 1: Create base64-encoded credentials

```bash
echo -n 'registry.example.com' | base64
# Output: cmVnaXN0cnkuZXhhbXBsZS5jb20=

echo -n 'myusername' | base64
# Output: bXl1c2VybmFtZQ==

echo -n 'mypassword' | base64
# Output: bXlwYXNzd29yZA==
```

### Step 2: Create the Secret

Create a file named `registry-secret.yaml`:

```yaml
apiVersion: v1
kind: Secret
metadata:
  name: my-registry-credentials
  namespace: kubescape
  labels:
    kubescape.io/registry: creds
type: Opaque
data:
  registry: cmVnaXN0cnkuZXhhbXBsZS5jb20=   # registry.example.com
  username: bXl1c2VybmFtZQ==                # myusername
  password: bXlwYXNzd29yZA==                # mypassword
```

Apply the secret:

```bash
kubectl apply -f registry-secret.yaml
```

### Step 3: Automatic Discovery

Kubescape automatically discovers secrets with the label `kubescape.io/registry=creds` in the `kubescape` namespace and uses them for registry authentication during image scans.

> **Note:** The `registry` field should contain the registry hostname without the `http://` or `https://` prefix.

---

## Features

### Continuous Scanning

When enabled, the Operator watches for changes to Kubernetes resources and automatically triggers rescans when configurations change.

**Enable via Helm:**
```bash
helm upgrade kubescape kubescape/kubescape-operator \
  -n kubescape \
  --set capabilities.continuousScan=enable
```

**Configure matching rules** to specify which resources to watch:
```json
{
  "match": [
    {
      "apiGroups": ["apps"],
      "apiVersions": ["v1"],
      "resources": ["deployments"]
    }
  ],
  "namespaces": ["default", "production"]
}
```

### Admission Controller

The admission controller validates workloads against security policies before they are admitted to the cluster.

**Enable via Helm:**
```bash
helm upgrade kubescape kubescape/kubescape-operator \
  -n kubescape \
  --set capabilities.admissionController=enable
```

When enabled, the Operator runs an HTTPS webhook server on port `8443` that integrates with Kubernetes admission control.

### SBOM Export to Dependency-Track

The Operator sends the SBOM of every running image, as node-agent built it, to [Dependency-Track](https://dependencytrack.org): one project per image and namespace, kept current as workloads change. It needs `nodeSbomGeneration`, but neither kubevuln nor registry access. Where projects go is configurable, and namespaces can send their images under projects that already exist with `kubescape.io/dtrack-*` annotations.

**Enable via Helm**, with the API key in a Secret you create in the Kubescape namespace:
```bash
helm upgrade kubescape kubescape/kubescape-operator \
  -n kubescape \
  --set capabilities.nodeSbomGeneration=enable \
  --set capabilities.sbomExport=enable \
  --set sbomExport.dependencyTrack.url=https://dtrack.example.com \
  --set sbomExport.dependencyTrack.apiKeySecret.name=dependency-track
```

See [SBOM export to Dependency-Track](docs/features/sbom-export.md) for the project layout and its annotations, the size limit, the settings and the permissions the API key needs.

---

## Development

### Building from Source

```bash
# Clone the repository
git clone https://github.com/kubescape/operator.git
cd operator

# Build
go build -o operator .

# Build for Linux (cross-compile)
CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -o operator .

# Build Docker image
make docker-build TAG=dev
```

### VS Code Configuration

<details>
<summary><b>.vscode/launch.json</b></summary>

```json
{
  "version": "0.2.0",
  "configurations": [
    {
      "name": "Launch Operator",
      "type": "go",
      "request": "launch",
      "mode": "auto",
      "program": "${workspaceRoot}",
      "env": {
        "CONFIG": "${workspaceRoot}/.vscode/clusterData.json"
      },
      "args": ["-alsologtostderr", "-v=4"]
    }
  ]
}
```
</details>

<details>
<summary><b>.vscode/clusterData.json</b></summary>

```json
{
  "kubevulnURL": "127.0.0.1:8081",
  "kubescapeURL": "127.0.0.1:8080",
  "accountID": "",
  "clusterName": "dev-cluster"
}
```
</details>

**Remember to port-forward the required services:**
```bash
kubectl port-forward -n kubescape service/kubescape 8080:8080 &
kubectl port-forward -n kubescape service/kubevuln 8081:8080 &
```

### Generating Swagger Documentation

```bash
go generate ./...
```

This updates `docs/swagger.yaml` with the latest API specification.

---

## Troubleshooting

### Common Issues

#### Operator pod is not starting

Check the pod logs:
```bash
kubectl logs -n kubescape -l app.kubernetes.io/name=operator
```

Common causes:
- Missing ConfigMaps (`kubescape-config`, `kubescape-capabilities`)
- Unable to connect to Kubernetes API server
- Invalid configuration files

#### Scans are not being triggered

1. Verify the Operator is running:
   ```bash
   kubectl get pods -n kubescape -l app.kubernetes.io/name=operator
   ```

2. Check that Kubescape/Kubevuln services are accessible:
   ```bash
   kubectl get svc -n kubescape
   ```

3. Check Operator logs for errors:
   ```bash
   kubectl logs -n kubescape -l app.kubernetes.io/name=operator --tail=100
   ```

#### REST API returns errors

1. Ensure you're using the correct port (default: 4002)
2. Verify the request body matches the expected schema (see [API Documentation](#api-documentation))
3. Check that the target components (Kubescape, Kubevuln) are enabled in capabilities

#### Continuous scanning not working

1. Verify continuous scanning is enabled:
   ```bash
   kubectl get configmap -n kubescape kubescape-capabilities -o yaml | grep continuousScan
   ```

2. Check that `matchingRules.json` is properly configured

3. Verify the watched namespaces contain the expected resources

### Debug Mode

Enable debug logging by setting the log level:
```bash
kubectl set env deployment/operator -n kubescape LOG_LEVEL=debug
```

When debug mode is enabled, a pprof server starts on port `6060` for profiling.

### Getting Help

- 📖 [Kubescape Documentation](https://kubescape.io/docs/)
- 💬 [Slack Community](https://cloud-native.slack.com/archives/C04EY3ZF9GE)
- 🐛 [GitHub Issues](https://github.com/kubescape/operator/issues)

---

## Contributing

We welcome contributions! Please see our [Contributing Guidelines](https://github.com/kubescape/project-governance/blob/main/CONTRIBUTING.md) for details.

- [Code of Conduct](https://github.com/kubescape/project-governance/blob/main/CODE_OF_CONDUCT.md)
- [Governance](https://github.com/kubescape/project-governance/blob/main/GOVERNANCE.md)
- [Security Policy](https://github.com/kubescape/project-governance/blob/main/SECURITY.md)

---

## License

Copyright 2021-2024 Kubescape Authors

Licensed under the Apache License, Version 2.0. See [LICENSE](LICENSE) for the full license text.

---

## Contributors

Thanks to everyone who has contributed to Kubescape Operator!

<a href="https://github.com/kubescape/operator/graphs/contributors">
  <img src="https://contrib.rocks/image?repo=kubescape/operator" alt="Kubescape Operator Contributors" />
</a>
