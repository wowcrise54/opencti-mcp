"""Trusted local operator CLI. Never expose it to the agent's execution environment."""
import argparse
import json

from opencti_mcp.config import Settings
from opencti_mcp.infrastructure.client import OpenCTIClientFactory
from opencti_mcp.infrastructure.workflow_store import WorkflowStore


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="command", required=True)
    view = sub.add_parser("view")
    approve = sub.add_parser("approve")
    for command in (view, approve):
        command.add_argument("draft_id")
        command.add_argument("plan_id")
    approve.add_argument("snapshot_digest")
    approve.add_argument("--reviewer", required=True)
    receipt = sub.add_parser("record-receipt")
    receipt.add_argument("receipt_file")
    args = parser.parse_args()
    store = WorkflowStore.from_factory(OpenCTIClientFactory(Settings.from_env()))
    if store is None:
        parser.error("OPENCTI_MCP_WORKFLOW_DB must be configured")
    if args.command == "view":
        print(json.dumps(store.plan(args.draft_id, args.plan_id), indent=2, ensure_ascii=False))
    elif args.command == "approve":
        store.approve(args.draft_id, args.plan_id, args.snapshot_digest, args.reviewer)
        print("Approved")
    else:
        with open(args.receipt_file, encoding="utf-8") as source:
            store.record_receipt(json.load(source))
        print("Receipt recorded")


if __name__ == "__main__":
    main()
