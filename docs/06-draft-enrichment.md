# Draft observable enrichment

## Extract and stage

Install the optional local PDF extractor with `pip install '.[pdf]'`. On the agent host run `extract-ioc-ledger report.pdf appendix.pdf --exclusion-file exclusions.txt --output ioc-ledger.json`. The UTF-8 exclusion file contains one exact domain or IP per line and supports full-line `#` comments. Review source locations, warnings and candidates before staging. The extractor reads the PDF text layer and flags pages with no text for separate OCR. The ledger contains raw provenance and should remain local to the workflow.

Use `stage_draft_observables(draft_id, items, marking_ids, idempotency_key)` to preview a batch, then submit it with `dry_run=false, confirm=true` and the same key. Items accept `observable_type`, `value`, and optional `description`. The response preserves the order of the batch and reports `planned`, `already_staged`, `conflict`, `submitted`, `unconfirmed`, or `not_attempted`. After an uncertain write, reconcile the current draft before retrying. Replaying a submitted batch returns its stored outcomes within the existing idempotency retention window.

## Enrich and verify

`enrich_draft_observables(draft_id, connector, dry_run=true, confirm=false)` by default targets Domain-Name, IPv4-Addr and IPv6-Addr objects in an open draft, excluding pending deletions; `ip_only`/`domain_only` (mutually exclusive) restrict the server-side selection to that type, so unselected types are never sent to the provider. Select a single active connector by exact OpenCTI name or ID. The preview reports planned and unsupported objects without submitting any jobs.

Execution requires `OPENCTI_MCP_WRITE_ENABLED=true`, `dry_run=false`, and `confirm=true`. Use only a connector approved to receive the draft's data: it may send observables to an external provider. The configured bulk-write limit applies to the number of jobs. The tool uses OpenCTI's `askEnrichment` with `opencti-draft-id` and does not publish or discard the draft.

Pass `all_types=true` to include all observable types in the draft, including URLs and files, in connector eligibility checks. Choose at most one of `all_types`, `ip_only`, and `domain_only`.

For a large draft, preview the full selection and split the planned IDs into disjoint batches no larger than the returned `max_bulk`. Pass each batch as `observable_ids` with the same type selection and preview it before execution. The tool rejects the entire batch before submitting work if any requested ID lacks an eligible change in the draft.

Pass `draft_id` to `create_observable` to create the object inside an open draft. Use `add_label` with the same `draft_id` to attach an existing label to an editable observable or STIX domain object in that draft.

`queued` means OpenCTI supplied a work ID, not that enrichment is complete or results were saved. `unconfirmed` means no work ID was obtained; check OpenCTI's work history before retrying, as a request can time out after submission.

Use `get_draft_enrichment_summary` with up to 100 work IDs to check status. Set `include_changes=false` for polling and `include_evidence=true` to request work context and connector messages. An entry with completed work and recorded errors is counted as `complete_with_errors`. Work evidence may lack an attributable verdict. Use the draft cursor to review further pages of changes without resending work IDs.

`get_draft_entities` returns observable values, scores, labels, pending operations, and note contents. Use `include_details=false` for the basic listing or `get_draft_entity_counts` for counts by concrete type across all pages.
П
Before publishing, run `reconcile_ioc_draft` with per-observable decisions (`keep`, `remove`, `review`), exact exclusions, and separately reviewed connector change IDs. Review the resulting linked and unexpected changes before approving a commit. Save the expected set of keepers with their draft STIX IDs and metadata.

After the draft reaches `validated`, call `verify_draft_publication` with `draft_id`, `label`, and batches of up to 100 `expected` objects. Each accepts `observable_type`, `value`, optional `standard_id`, `score` and `markings`. The result distinguishes exact-value matches with changed IDs from missing and unresolved objects. Expected markings must all be present. The legacy `standard_ids` input continues to check IDs and labels. Verification reports current state, including pre-existing objects.
