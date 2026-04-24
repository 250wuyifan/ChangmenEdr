# ChangmenWfp

Kernel WFP/callout driver sources migrated from the standalone WFP repo. Output binary name: **ChangmenWfp.sys** (see `ChangmenWfp.vcxproj` `TargetName`).

## Control plane

User-mode **ChangmenAgent** talks to the existing user-visible symbol **`\\.\MY_WFP_SYM_NAME`** for block-rule IOCTLs (see `FileName.c` `SYM_NAME`). Renaming the symbolic link to a `Changmen*` name is a follow-up; behavior matches the prior WFP sample.

- `IOCTL_WFP_SET_BLOCK_RULE` (`0x901`) — enable/disable block policy + remote IPv4 (host order) + port.

## Telemetry (flow events to cloud)

- **`IOCTL_WFP_READ_EVENTS` (`0x902`)** — `METHOD_BUFFERED` read. Output: [`WFP_READ_EVENTS_HEADER`](../ChangmenCommon/ChangmenWfpTelemetry.h) followed by `RecordCount` × [`WFP_FLOW_RECORD`](../ChangmenCommon/ChangmenWfpTelemetry.h).
- Kernel keeps a **fixed ring** (`WFP_TELEMETRY_RING_CAPACITY`, default 1024) of IPv4 ALE connect / recv-accept classify events (five-tuple, PID, process path, permit vs block). When full, oldest entries are overwritten and **`LostSinceLastRead`** is incremented until the next successful read.
- **ChangmenAgent** opens `\\.\MY_WFP_SYM_NAME` in a background thread, drains the ring, serializes JSON with **`sensor=wfp`**, and enqueues into the same **`pending`** queue as EDR/minifilter for `POST /v1/ingest/batch`.
- Disable with environment variable **`CHANGMEN_ENABLE_WFP_TELEMETRY=0`** (or `false` / `off`). Default is on when the variable is unset (same convention as `CHANGMEN_ENABLE_FILTER`).

## INF / packaging

This tree does not ship a checked-in production INF (the upstream tree only had a generated `x64\Debug\WFP.inf`). Add a proper **ChangmenWfp.inf** via the WDK “Empty WDM Driver” or WFP sample template, then add `<Inf Include="ChangmenWfp.inf" />` to the vcxproj and include the project in **ChangmenEDR.sln** when ready.

## Traffic note

Every ALE classify invocation can enqueue an event; busy hosts may fill the ring quickly. Tune ring size in [`ChangmenWfpTelemetry.h`](../ChangmenCommon/ChangmenWfpTelemetry.h) only together with Agent poll cadence.

**Ping (ICMP)** often does **not** hit the same **ALE auth connect / recv-accept** IPv4 layers as TCP; you may see **no** WFP records when only pinging. Use a **TCP** test (e.g. `curl http://1.1.1.1` or browse HTTP) to generate flow telemetry.

**ChangmenAgent** keeps WFP JSON in a **separate `pendingWfp` queue** (not the EDR `pending` queue) so heavy EDR backlog cannot starve WFP uploads; each ingest batch still merges up to **80** WFP events before filling the rest with EDR/minifilter.
