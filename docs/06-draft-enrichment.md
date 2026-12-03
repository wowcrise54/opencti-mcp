# Draft observable enrichment

`enrich_draft_observables(draft_id, connector, dry_run=true, confirm=false)` by default targets Domain-Name, IPv4-Addr and IPv6-Addr objects in an open draft, excluding pending deletions; `ip_only`/`domain_only` (mutually exclusive) restrict the server-side selection to that type, so unselected types are never sent to the provider. Select a single active connector by exact OpenCTI name or ID. The preview reports planned and unsupported objects without submitting any jobs.

Execution requires `OPENCTI_MCP_WRITE_ENABLED=true`, `dry_run=false`, and `confirm=true`. Use only a connector approved to receive the draft's data: it may send observables to an external provider. The configured bulk-write limit applies to the number of jobs. The tool uses OpenCTI's `askEnrichment` with `opencti-draft-id` and does not publish or discard the draft.

`queued` means OpenCTI supplied a work ID, not that enrichment is complete or results were saved. `unconfirmed` means no work ID was obtained; check OpenCTI's work history before retrying, as a request can time out after submission.
