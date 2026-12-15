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
Before publishing, run `reconcile_ioc_draft` with per-observable decisions (`keep`, `remove`, `review`), exact exclusions, and separately reviewed connector change IDs. Review the resulting linked and unexpected changes before approving a commit. Save the expected set of keepers with their draft STIX IDs and metadata.

After the draft reaches `validated`, call `verify_draft_publication` with `draft_id`, `label`, and batches of up to 100 `expected` objects. Each accepts `observable_type`, `value`, optional `standard_id`, `score` and `markings`. The result distinguishes exact-value matches with changed IDs from missing and unresolved objects. Expected markings must all be present. The legacy `standard_ids` input continues to check IDs and labels. Verification reports current state, including pre-existing objects.


## Guarded workflow (experimental)

The Docker Compose service mounts persistent workflow and idempotency databases.
Outside Compose, configure OPENCTI_MCP_WORKFLOW_DB explicitly. Protect the database
and upstream credentials from agent shell access. Jobs are scoped to the upstream
credential and draft. A reserved job with no work ID must be investigated, not
resubmitted. This version permits one enrichment submission per observable and
connector in a draft.

The enrichment summary automatically pages recorded work IDs when no IDs are supplied.
Use next_work_cursor as work_cursor independently of the draft entity cursor.
An unavailable changes section no longer suppresses work status. A verdict is
verified only from an independently trusted receipt matching the recorded work,
observable, value, connector and draft. No verdict is derived from score. A connector
adapter is still required to write those receipts automatically; the existing
OpenTIP connector is not modified in this repository.

The read-only check_draft_hash_collisions tool checks exact ownership of supported
hashes in draft and main. It fails closed if lookup is incomplete. Live filter
support for MD5 and SHA-1 must be confirmed. It does not prevent the external
connector from importing conflicting hashes before the check.

Strict publication is opt-in via OPENCTI_MCP_STRICT_IOC_PUBLICATION=true and applies
to all MCP draft commits in that deployment. Prepare a plan with
prepare_draft_publication using final decisions, expected standard IDs, scores,
markings, exact exclusions and reviewed_changes (ID to content digest). Review all
change digests; the plan is not a substitute for analyst review. keep_without_label
means the target label must be absent. A generic accepted_change_ids list cannot
override deletes in reconciliation. Use dry_run=false and confirm=true to save a
plan after preview.

From a trusted operator environment (not the agent shell), inspect and approve:

    python -m opencti_mcp.workflow_admin view DRAFT_ID PLAN_ID
    python -m opencti_mcp.workflow_admin approve DRAFT_ID PLAN_ID SNAPSHOT_DIGEST --reviewer OPERATOR

The CLI must use the same upstream credential and workflow database as the MCP
instance. The reviewer field is an operator audit label, not authentication;
security depends on OS/database access control. A trusted connector adapter may
also record a structured receipt with record-receipt RECEIPT_FILE. Never give the
agent access to the database or the approval/receipt CLI.

Call commit_draft with publication_plan_id and normal write confirmation. Strict
mode rechecks the plan and records an irreversible submission reservation before
calling OpenCTI. Unconfirmed commits need operator investigation. The guard cannot
atomically lock direct OpenCTI API/UI activity; upstream changes between the final
check and mutation remain a race. Test against the installed OpenCTI schema before
enabling strict mode in production.

### Existing Docker volumes and SQLite permissions

The MCP image runs as UID/GID 65532 and creates /data with ownership
65532:65532 and mode 0700. New named volumes inherit these permissions.
An existing volume created with root ownership is not repaired by rebuilding
the image. Stop MCP, rebuild, and repair the existing named volume once:

    docker compose stop opencti-mcp
    docker compose build opencti-mcp
    docker compose run --rm --no-deps --user 0:0 --entrypoint sh opencti-mcp -c 'chown 65532:65532 /data && chmod 0700 /data && find /data -maxdepth 1 -type f -name "*.sqlite3*" -exec chown 65532:65532 {} + -exec chmod 0600 {} +'
    docker compose up -d --no-deps --force-recreate opencti-mcp

This preserves the databases and their journal/WAL files. Do not remove the
volume to fix permissions. The root override is for this one maintenance
command only; the server must continue running as UID 65532. For custom
database paths or bind mounts, ensure the runtime user owns and can write
the parent directory and existing database files.

### Signed OpenTIP receipts (v1)

Configure the same `OPENTIP_RECEIPT_KEY` (64 hex characters, separate from API tokens) on the MCP server and custom Kaspersky connector. The verifier is restricted to `OPENCTI_MCP_OPENTIP_RECEIPT_CONNECTOR_ID` (defaults to the existing Kaspersky connector ID). The connector uses the PyCTI callback result saved in work messages. No public receipt-writing tool or HTTP endpoint is added.

`get_draft_enrichment_summary(include_evidence=true)` validates the signature, exact recorded draft/work/observable/connector identity, observable type and provider query digest, then persists the signed receipt in the credential-scoped workflow database. Invalid, missing, conflicting or mismatched receipts are unresolved. `provider_status=no_report` is a verified lookup outcome, not a clean verdict; `provider_verdict=null` also covers unknown provider zones. The actual work status is independent of the provider result. `generated_note_ids` are STIX IDs emitted by the connector, not proof of imported Notes; `evidence_import_verified=false` remains explicit. Receipt ID identifies the signed provider evidence itself. A receipt does not override score, review or publication rules.

Keys must be protected from agent execution and supplied to both services via their private environment files. Key rotation invalidates verification of old signed receipts unless the old key is restored in a controlled environment. Existing work messages without receipts cannot be retroactively attributed. Confirm that work messages preserve the complete signed payload on the deployed September platform before enabling automated decisions. Failed connector callbacks and failed submission attempts do not emit success receipts. Worker import errors remain visible in the work record.

### Full-ledger coverage check

The updated PDF extractor adds stable candidate IDs and per-page coverage. Scheme-less host/path/query strings remain URL review candidates, never independent host or hash matches. Before staging, save a JSON array with one `{ "candidate_id": "...", "decision": "stage|review|excluded|non_ioc|unsupported", "reason": "..." }` record for every candidate in the original full ledger, including appendices. Run:

    extract-ioc-ledger --validate-partition ledger.json decisions.json --output checked.json

Nonzero exit or `ready=false` means the selection is incomplete or invalid; no staging candidates are returned. This verifies candidate accounting, not OCR coverage or analyst judgment. The currently installed extractor must be upgraded separately; modifying this repository does not replace a previously pinned local executable.

### Draft services (evidence, decisions and batches)

Deploy this MCP branch before deploying the schema-2 receipt connector. `get_draft_relationships` reads directed endpoints and aliases without querying the main context for each relation. `audit_draft_evidence` refreshes work evidence and matches signed Note content and target/author references; remapped Note IDs are supported if the content and references survive import. `matched_relationship` means an emitted relationship matches an ID/alias and directed endpoints, not proof of mutation causality. Schema-1 works retain provider attribution, but their imported Notes are `legacy_unresolved`. Partial reads report section errors; never interpret unavailable data as missing artifacts. The service does not automatically accept artifacts for publication.

Use `classify_ioc_draft` with all staged source candidate IDs, observable IDs, exact values/types and explicit source/risk assessments. Preview, then persist with `dry_run=false, confirm=true`, using the expected previous revision (0 for a new ledger). Default policy uses strict network score >20, verified current signed provider evidence, conservative Red-only automatic file/URL retention, default OpenTIP score mapping and TLP:AMBER. Missing/conflicting evidence or partial works require review. The caller must independently verify source validity, exclusions and shared infrastructure impact. `revise_draft_decisions` stores explicit candidate-level overrides and authorization reference in a new revision; an asserted user instruction is not independent proof of human approval. `get_draft_decision_ledger` reads the current or historical revision and returns label IDs, removal items and reconciliation decisions including expected metadata for retained objects. Keeping a pre-existing label without applying a new one is not equivalent to absence; current keep_without_label reconciliation requires absence.

`bulk_add_draft_labels` and `bulk_remove_draft_entities` preview bounded explicit changes in an open, idle draft. Execute the same request with the returned `preview_digest`, a stable `idempotency_key`, `dry_run=false`, and `confirm=true`. For source candidates pass `decision_revision` from the saved ledger; mismatched decisions, metadata or stale revision block execution. Artifact removals require separately reviewed explicit IDs and omit the decision revision. Batch removal is destructive-profile only, reverts draft changes (never deletes main-context entities), and rejects linked-only changes. Both methods return per-item mutation status and readback. A batch is not an atomic GraphQL operation; it stops on unknown mutation outcome and does not retry blindly. Replay of a completed idempotency key returns its saved result, not fresh verification. Persistent idempotency must be configured for restart safety. Re-read state after partial results. The legacy individual tools remain available; the ledger binding is optional and is not server-enforced publication policy.

Before publication still audit all derived entities, linked changes, deletes, sightings, work outcomes and hash collisions; run reconciliation with the saved revision, and use the separately authorized Publication Guard where enabled. These services do not modify the existing commit policy or enable strict mode.

### Optional score-only / no-Note workflow

The operator may select `classify_ioc_draft(policy_version="min-obr-score-v1")` explicitly. The existing default `min-obr-v1` remains unchanged. The score-only policy requires a verified current work with status `complete`, verified observable identity, source/exclusion/infrastructure checks, and valid metadata. For every supported staged type, stored integer score >20 is keep, 0..20 is remove; missing/invalid scores and technical errors require review. Notes, signed provider receipts and provider verdicts are not classification prerequisites. A successful no-report lookup can leave an older score intact; this policy uses the stored rating and does not prove a new malicious provider verdict. The revision records the policy version. Do not silently switch policies or overwrite existing revisions.

Set `KASPERSKY_CREATE_NOTE=false` in the custom connector deployment environment and recreate that container before new runs. This prevents new OpenTIP Notes; it does not remove previously imported Notes, disable all related entities, or alter the platform. Keep receipt signing enabled if desired; the score-only classifier does not require the key. If Notes still appear, revert only explicitly identified, connector-generated current-draft create changes, with preview and readback. Never delete existing main Notes or accept unexpected Note updates/deletes just to pass reconciliation. The score-only skill still requires complete artifact audit, hash collision checks and independent publication authorization.

### Ledger-driven workflow tools

`get_draft_workflow_status` summarizes recorded works, draft changes and the latest decision revision. `apply_draft_decisions` takes only draft ID and latest decision revision, derives the actual remaining label/removal operations from live rows, previews bounded batches and executes them with a stable parent idempotency key and preview digest. It requires the destructive profile. No automatic artifact removals, and REVIEW blocks application. Linked-only residuals are not removed again; audit them separately. A stopped batch is not an atomic rollback. `reconcile_draft_ledger` uses the saved revision's expected metadata and the publication evaluator, with explicit reviewed change digests and supplemental exact exclusions. Score-only reconciliation blocks active Notes even if reviewed. It is not approval and does not commit. `generate_draft_report` returns paginated staged-candidate rows with historical decision metadata and current open-draft observations. Original source coverage and unsupported unstaged values still need to accompany the report. None of these tools changes the old publication guard enforcement or retry policy.

`prepare_draft_ledger_publication` saves the successful reconciliation as a plan only with a matching snapshot digest and explicit confirmation. Its snapshot binds the current ledger revision, full ledger digest and score-only no-Note gate. Strict commit rechecks the revision and the same gates; changing the ledger invalidates the plan. Score-only reconciliation checks current work identity and status without verifying provider receipts. Legacy plans and tools remain available. Strict enforcement is still opt-in; this does not protect direct UI/API commits.
