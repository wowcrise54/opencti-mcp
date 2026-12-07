from types import SimpleNamespace
from unittest.mock import Mock

from opencti_mcp.services.containers import ContainerService


def test_report_object_filter_is_applied_before_pagination():
    api = Mock()
    api.query.return_value = {"data": {"container": {
        "id": "report", "entity_type": "Report", "objects": {
            "edges": [{"node": {"id": "technique"}}],
            "pageInfo": {"hasNextPage": True, "endCursor": "next"},
        },
    }}}
    service = ContainerService(SimpleNamespace(create=lambda: api))
    result = service.objects("report", 1, None, ("Attack-Pattern",))
    assert result["data"]["items"] == [{"id": "technique"}]
    assert result["pagination"]["next_cursor"] == "next"
    assert api.query.call_args.args[1]["types"] == ["Attack-Pattern"]

def test_container_create_dry_run_does_not_contact_opencti():
    from opencti_mcp.services.containers import ContainerWriteService
    from opencti_mcp.services.write import WriteService

    factory = Mock()
    containers = ContainerWriteService(WriteService(factory))
    result = containers.create("note", ["entity"], ["marking"], True, False, content="Finding")
    assert result["status"] == "dry_run"
    factory.create.assert_not_called()
