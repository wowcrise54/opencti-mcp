import logging
from functools import wraps
from inspect import signature
from uuid import uuid4


log = logging.getLogger("opencti_mcp.audit")
_PARTIAL_RESULTS = {"partial", "link_unconfirmed", "unconfirmed"}


def audit_mutation(tool_name, function):
    parameters = signature(function, eval_str=True)

    @wraps(function)
    def audited(*args, **kwargs):
        bound = parameters.bind(*args, **kwargs)
        bound.apply_defaults()
        dry_run = bound.arguments["dry_run"]
        audit_id = uuid4()
        log.info("audit_id=%s tool=%s phase=attempt dry_run=%s", audit_id, tool_name, dry_run)
        try:
            result = function(*args, **kwargs)
        except Exception:
            log.info("audit_id=%s tool=%s phase=result outcome=exception", audit_id, tool_name)
            raise
        data = result.get("data")
        status = data.get("status") if isinstance(data, dict) else None
        outcome = "error" if not result.get("success") else "partial" if status in _PARTIAL_RESULTS else "success"
        error = result.get("error") or {}
        log.info(
            "audit_id=%s tool=%s phase=result outcome=%s error_code=%s request_id=%s",
            audit_id, tool_name, outcome, error.get("code"), (result.get("meta") or {}).get("request_id"),
        )
        return result

    audited.__signature__ = parameters
    audited.__annotations__ = {
        **{name: param.annotation for name, param in parameters.parameters.items()},
        "return": parameters.return_annotation,
    }
    return audited
