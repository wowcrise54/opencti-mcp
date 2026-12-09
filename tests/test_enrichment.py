import unittest
from types import SimpleNamespace
from unittest.mock import patch

from opencti_mcp.core.common import ToolError
from opencti_mcp.services.write import WritePolicy, WriteService

DRAFT = '9bf06210-446c-4ef4-b727-25292da7a278'


def test_batch_staging_stops_on_unknown_write_and_does_not_replay():
    service = WriteService(SimpleNamespace(create=lambda: object()), WritePolicy(True))
    items = [{"observable_type": "Domain-Name", "value": name}
             for name in ("one.test", "two.test", "three.test")]
    with (
        patch.object(service, "_verify_markings"),
        patch.object(service, "_require_open_draft"),
        patch.object(service, "_draft_graphql", return_value={"draftWorkspaceEntities": {
            "edges": [], "pageInfo": {"hasNextPage": False},
        }}),
        patch.object(service, "_create_draft_observable", side_effect=[
            {"id": "one", "status": "submitted"}, TimeoutError(),
        ]) as create,
    ):
        args = (DRAFT, items, ["marking"], "batch-01", False, True)
        first = service.stage_draft_observables(*args)
        assert service.stage_draft_observables(*args) == first
        assert create.call_count == 2
    assert [row["status"] for row in first["items"]] == ["submitted", "unconfirmed", "not_attempted"]


def test_create_observable_in_draft():
    service = WriteService(SimpleNamespace(create=lambda: object()), WritePolicy(True))
    with (
        patch.object(service, "_verify_markings"),
        patch.object(service, "_require_open_draft") as require_open,
        patch.object(service, "_draft_graphql", return_value={"stixCyberObservableAdd": {"id": "obs-123"}}) as graphql,
    ):
        result = service.create_observable(
            "StixFile", "a" * 64, ["mark-123"], score=20,
            dry_run=False, confirm=True, draft_id=DRAFT,
        )
    require_open.assert_called_once_with(DRAFT)
    assert result["draft_id"] == graphql.call_args.args[0] == DRAFT
    inputs = graphql.call_args.args[2]
    assert inputs["observable"]["hashes"] == [{"algorithm": "SHA-256", "hash": "a" * 64}]
    assert inputs["score"] == 20


def test_add_existing_label_in_draft():
    service = WriteService(SimpleNamespace(create=lambda: object()), WritePolicy(True))
    target = {"id": "obs-123", "parent_types": ["Stix-Cyber-Observable"],
              "draftVersion": {"draft_operation": "create"}}
    with (
        patch.object(service, "_require_open_draft"),
        patch.object(service, "_get_label", return_value={"id": "label-123"}),
        patch.object(service, "_draft_graphql", side_effect=[
            {"stixCoreObject": target},
            {"stixCyberObservableEdit": {"relationAdd": {"id": "relation-123"}}},
        ]) as graphql,
    ):
        result = service.add_label("obs-123", "min_obr", dry_run=False, confirm=True, draft_id=DRAFT)
    assert result == {"id": "obs-123", "draft_id": DRAFT, "status": "applied"}
    assert all(call.args[0] == DRAFT for call in graphql.call_args_list)
    assert graphql.call_args.args[2]["input"] == {"toId": "label-123", "relationship_type": "object-label"}


class EnrichmentTests(unittest.TestCase):
    def test_locked_draft_is_reported_from_graphql_http_error(self):
        response = SimpleNamespace(
            json=lambda: {"errors": [{"extensions": {"code": "DRAFT_LOCKED"}}]},
        )
        factory = SimpleNamespace(settings=SimpleNamespace(
            url="https://opencti.example", token="test-token", verify_tls=True, timeout=1,
        ))
        service = WriteService(factory, WritePolicy(False))
        with patch("requests.post", return_value=response):
            with self.assertRaises(ToolError) as error:
                service._draft_graphql(DRAFT, "query { draftWorkspace { id } }", {})
        self.assertEqual(error.exception.code, "DRAFT_LOCKED")

    def run_tool(self, *, enabled=False, **flags):
        service = WriteService(SimpleNamespace(settings=None), WritePolicy(enabled))
        return service.enrich_draft_observables(DRAFT, 'Hygiene', **flags)

    @staticmethod
    def response(query, variables):
        if 'draftWorkspaceEntities' in query:
            after = variables['after']
            types = ['Domain-Name', 'IPv4-Addr', 'StixFile'] if after else ['Domain-Name']
            return {'draftWorkspace': {'id': DRAFT, 'draft_status': 'open'}, 'draftWorkspaceEntities': {
                'pageInfo': {'hasNextPage': not after, 'endCursor': 'next'},
                'edges': [{'node': {'id': kind, 'entity_type': kind, 'observableId': kind, 'draftVersion': {'draft_operation': 'create'}}} for kind in types],
            }}
        if 'enrichmentConnectors' in query:
            return {'enrichmentConnectors': [{'id': 'hygiene-123', 'name': 'Hygiene', 'active': True}] if variables['type'] == 'Domain-Name' else []}
        return {'stixCoreObjectEdit': {'askEnrichment': {'id': 'work-123'}}}

    def test_preview_paginates_deduplicates_and_filters_by_connector(self):
        with patch.object(WriteService, '_draft_graphql', side_effect=lambda draft, q, v: self.response(q, v)) as call:
            result = self.run_tool()
        self.assertEqual([x['observable_id'] for x in result['items'] if x['status'] == 'planned'], ['Domain-Name'])
        self.assertEqual([x['observable_id'] for x in result['items'] if x['status'] == 'unsupported'], ['IPv4-Addr'])
        self.assertTrue(all(c.args[0] == DRAFT and 'mutation' not in c.args[1] for c in call.call_args_list))

    def test_write_disabled_and_confirmation_are_enforced_before_network(self):
        for enabled, confirm, code in [(False, True, 'WRITE_DISABLED'), (True, False, 'CONFIRMATION_REQUIRED')]:
            with self.subTest(code=code), self.assertRaises(ToolError) as error:
                self.run_tool(enabled=enabled, dry_run=False, confirm=confirm)
            self.assertEqual(error.exception.code, code)

    def test_confirmed_call_returns_work_id(self):
        with patch.object(WriteService, '_draft_graphql', side_effect=lambda draft, q, v: self.response(q, v)) as call:
            result = self.run_tool(enabled=True, dry_run=False, confirm=True)
        self.assertEqual(result['items'][0]['work_id'], 'work-123')
        mutations = [c.args for c in call.call_args_list if 'mutation' in c.args[1]]
        self.assertEqual(len(mutations), 1)
        self.assertEqual(mutations[0][0], DRAFT)
        self.assertEqual(mutations[0][2], {'id': 'Domain-Name', 'connector': 'hygiene-123'})

    def test_domain_only_restricts_selected_types(self):
        with patch.object(WriteService, '_draft_graphql', side_effect=lambda draft, q, v: self.response(q, v)):
            result = self.run_tool(domain_only=True)
        self.assertEqual([x['observable_id'] for x in result['items']], ['Domain-Name'])
        self.assertEqual(result['counts'], {'planned': 1, 'unsupported': 0, 'queued': 0, 'unconfirmed': 0})

    def test_all_types_includes_files_with_unsupported_connector_status(self):
        with patch.object(WriteService, '_draft_graphql', side_effect=lambda draft, q, v: self.response(q, v)):
            result = self.run_tool(all_types=True)
        self.assertIn(('StixFile', 'unsupported'), [(x['type'], x['status']) for x in result['items']])

    def test_explicit_batch_queues_only_selected_draft_observables(self):
        with patch.object(WriteService, '_draft_graphql', side_effect=lambda draft, q, v: self.response(q, v)) as call:
            result = self.run_tool(
                enabled=True, dry_run=False, confirm=True, all_types=True,
                observable_ids=['Domain-Name', 'Domain-Name'],
            )
        self.assertEqual([x['work_id'] for x in result['items']], ['work-123'])
        self.assertEqual(sum('mutation' in c.args[1] for c in call.call_args_list), 1)

    def test_explicit_batch_rejects_unknown_ids_before_mutating(self):
        with patch.object(WriteService, '_draft_graphql', side_effect=lambda draft, q, v: self.response(q, v)) as call:
            with self.assertRaises(ToolError) as error:
                self.run_tool(
                    enabled=True, dry_run=False, confirm=True, all_types=True,
                    observable_ids=['Domain-Name', 'not-in-draft'],
                )
        self.assertEqual(error.exception.code, 'DRAFT_OBSERVABLE_NOT_FOUND')
        self.assertTrue(all('mutation' not in c.args[1] for c in call.call_args_list))

    def test_ip_only_restricts_selected_types(self):
        with patch.object(WriteService, '_draft_graphql', side_effect=lambda draft, q, v: self.response(q, v)):
            result = self.run_tool(ip_only=True)
        self.assertEqual([x['observable_id'] for x in result['items']], ['IPv4-Addr'])
        self.assertEqual(result['counts'], {'planned': 0, 'unsupported': 1, 'queued': 0, 'unconfirmed': 0})

    def test_ip_only_and_domain_only_are_mutually_exclusive(self):
        with patch.object(WriteService, '_draft_graphql') as call:
            with self.assertRaises(ToolError) as error:
                self.run_tool(ip_only=True, domain_only=True)
        self.assertEqual(error.exception.code, 'INVALID_ARGUMENTS')
        self.assertEqual(call.call_count, 0)

def test_draft_transport_retries_reads_but_never_mutations(monkeypatch):
    from unittest.mock import Mock
    from requests.exceptions import Timeout
    import pytest
    from opencti_mcp.infrastructure.graphql import draft_graphql

    settings = SimpleNamespace(url="https://opencti.example", token="token", verify_tls=True, timeout=1)
    response = Mock()
    response.json.return_value = {"data": {"draftWorkspace": {"id": DRAFT}}}
    post = Mock(side_effect=[Timeout(), response, Timeout()])
    monkeypatch.setattr("requests.post", post)
    assert draft_graphql(settings, DRAFT, "query Check { draftWorkspace { id } }", {})
    with pytest.raises(Timeout):
        draft_graphql(settings, DRAFT, "mutation Change { field }", {})
    assert post.call_count == 3
    assert post.call_args.kwargs["headers"]["opencti-draft-id"] == DRAFT
    assert post.call_args.kwargs["allow_redirects"] is False
