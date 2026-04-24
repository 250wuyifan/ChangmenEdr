# ChangmenCommon

User-mode and kernel-mode shared definitions for the Changmen sensor stack.

- `ChangmenFilterEdrEvents.h` — minifilter communication port name (`\\ChangmenFilterPort`), `EDR_FILE_EVENT` layout, and user-mode `FILTER_MESSAGE_HEADER` wrapper types. Included by **ChangmenFilter** (kernel) and **ChangmenAgent** (FltLib consumer).
- `ChangmenIngestConstants.h` — JSON ingest envelope: `product`, `sensor` (`edr` / `minifilter` / `wfp`), `schemaVersion`. Used by **ChangmenAgent** only.
- `ChangmenWfpTelemetry.h` — WFP flow ring record layout, `IOCTL_WFP_READ_EVENTS`, ring capacity. Included by **ChangmenWfp.sys** (kernel) and **ChangmenAgent** (telemetry reader).

Do not fork duplicate event structs under `ChangmenFilter/`; extend fields here when the wire format changes.
