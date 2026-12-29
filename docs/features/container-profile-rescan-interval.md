# Container profile rescan interval

## Overview

`ContainerProfileWatch` (`watcher/containerprofilewatcher.go`) sends a `scanContainerProfile`
command to kubevuln when a ContainerProfile is added or modified. node-agent rewrites a
live profile every few minutes, and an aggregate profile changes whenever one of its pods
opens a new file or restarts, so without a limit the same profile is scanned many times
an hour. Each scan is a full relevancy scan and a full report upload.

`containerProfileRescanInterval` (default `1h`) is the minimum time between two scans of
the same profile while its learning state is unchanged.

## How it works

`HandleContainerProfileEvents` remembers, per profile UID, the resourceVersion, the
learning state and the time of the last scan it sent.

| Event | Result |
|-------|--------|
| First event for a profile | Scanned at once |
| Same resourceVersion as the last scan (watch replay) | Skipped |
| `kubescape.io/status` or `kubescape.io/completion` changed | Scanned at once |
| Any other update inside the interval | Deferred: the latest such update is scanned when the interval ends, plus a random delay of up to 10% of the interval |
| Update after the interval | Scanned at once |
| Deferred scan comes due but its pod or node cannot be found | Retried after 1m, doubling each time, up to 5 times; a deletion, a recreation or a later scan of the profile cancels the retries |
| Profile deleted | Its state and any deferred scan are dropped |
| Profile recreated under the same name (new UID) | The old state and deferred scan are dropped; the new profile is scanned at once |

A deferred scan wakes the handler on its own timer, not through the cooldown queue, so it
cannot replace a pending watch event (such as a deletion) of the same profile.

The watch carries metadata only, so the handler cannot tell which part of the profile
changed; the learning state is the only content signal it has.

## Configuration

| Setting | Default | Description |
|---------|---------|-------------|
| `containerProfileRescanInterval` | `1h` | Minimum time between relevancy scans of one ContainerProfile in the same learning state. `0` scans on every update. |

A deletion waits in the cooldown queue for 15 seconds before the handler sees it. A deferred
scan that comes due in that window is still sent; kubevuln then finds no profile.

The state is in memory: after an operator restart every profile is scanned once more.
