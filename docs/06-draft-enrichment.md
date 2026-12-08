# Draft observable enrichment

`enrich_draft_observables(draft_id, connector, dry_run=true, confirm=false)` by default targets Domain-Name, IPv4-Addr and IPv6-Addr objects in an open draft, excluding pending deletions; `ip_only`/`domain_only` (mutually exclusive) restrict the server-side selection to that type, so unselected types are never sent to the provider. Select a single active connector by exact OpenCTI name or ID. The preview reports planned and unsupported objects without submitting any jobs.

Execution requires `OPENCTI_MCP_WRITE_ENABLED=true`, `dry_run=false`, and `confirm=true`. Use only a connector approved to receive the draft's data: it may send observables to an external provider. The configured bulk-write limit applies to the number of jobs. The tool uses OpenCTI's `askEnrichment` with `opencti-draft-id` and does not publish or discard the draft.

Pass `all_types=true` to include all observable types in the draft, including URLs and files, in connector eligibility checks. Choose at most one of `all_types`, `ip_only`, and `domain_only`.

For a large draft, preview the full selection and split the planned IDs into disjoint batches no larger than the returned `max_bulk`. Pass each batch as `observable_ids` with the same type selection and preview it before execution. The tool rejects the entire batch before submitting work if any requested ID lacks an eligible change in the draft.

Pass `draft_id` to `create_observable` to create the object inside an open draft. Use `add_label` with the same `draft_id` to attach an existing label to an editable observable or STIX domain object in that draft.

`queued` means OpenCTI supplied a work ID, not that enrichment is complete or results were saved. `unconfirmed` means no work ID was obtained; check OpenCTI's work history before retrying, as a request can time out after submission.

Use `get_draft_enrichment_summary` with up to 100 work IDs to check their status. Each result includes its own error when a work could not be read. Use the draft cursor to review further pages of changes without resending the work IDs.

`get_draft_entities` returns observable values, scores, labels, pending operations, and note contents. Use `include_details=false` for the basic listing or `get_draft_entity_counts` for counts by concrete type across all pages.

Before publishing, save the `standard_id` values of the STIX core objects you expect to see in the main context. After the draft reaches `validated`, call `verify_draft_publication` with the `draft_id` and batches of up to 100 standard IDs. Optionally pass the expected label. The result checks current identity and label and includes the current `x_opencti_score` for observables and indicators. Compare scores separately. Matching objects may already have existed before publication.
