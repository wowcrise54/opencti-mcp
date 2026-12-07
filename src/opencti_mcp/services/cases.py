from opencti_mcp.core.common import ToolError, text_arg, unpack_page, validate_page
from opencti_mcp.core.pagination import relay_page
from opencti_mcp.services.write import WriteService


CASE_TYPES = ("Case-Incident", "Case-Rfi", "Case-Rft")
_CREATE_HANDLERS = {
    "Incident": "incident", "Case-Incident": "case_incident",
    "Case-Rfi": "case_rfi", "Case-Rft": "case_rft",
}
_SUMMARY = """id standard_id entity_type name description created_at updated_at
    status { id template { name } }"""
_INCIDENT = _SUMMARY + " incident_type severity source"


class CaseService:
    def __init__(self, factory):
        self.factory = factory

    @staticmethod
    def _list(handler, search, limit, cursor, fields, **filters):
        validate_page(limit, cursor)
        query = text_arg(search, "search", 256) if search is not None else None
        items, pagination = unpack_page(handler.list(
            search=query, first=limit, after=cursor, withPagination=True,
            customAttributes=fields, **filters,
        ), cursor)
        return {"data": {"items": items}, "pagination": pagination}

    def search_incidents(self, search, limit, cursor):
        return self._list(self.factory.create().incident, search, limit, cursor, _INCIDENT)

    def list_cases(self, search, case_type, limit, cursor):
        if case_type is not None and case_type not in CASE_TYPES:
            raise ToolError("INVALID_ARGUMENT", "Unsupported OpenCTI case type")
        return self._list(
            self.factory.create().stix_domain_object, search, limit, cursor,
            _SUMMARY, types=[case_type] if case_type else list(CASE_TYPES),
        )

    def get_case(self, case_id):
        result = self.factory.create().stix_domain_object.read(
            id=text_arg(case_id, "case_id", 200),
            customAttributes=_SUMMARY + """
                objectMarking { id definition }
                objectLabel { id value }
                ... on CaseIncident { severity priority }
                ... on CaseRft { severity priority }
            """,
        )
        if not result or result.get("entity_type") not in CASE_TYPES:
            raise ToolError("NOT_FOUND", "Case not found or inaccessible")
        return {"data": result}

    def _case_connection(self, case_id, selection, field, variables=None):
        variables = {"id": text_arg(case_id, "case_id", 200), **(variables or {})}
        pagination_args = ", $first: Int!, $after: ID" if "first" in variables else ""
        result = self.factory.create().query(
            f"""query CaseConnection($id: String!{pagination_args}) {{
                container(id: $id) {{ id entity_type {selection} }}
            }}""", variables,
        )["data"]["container"]
        if not result or result["entity_type"] not in CASE_TYPES:
            raise ToolError("NOT_FOUND", "Case not found or inaccessible")
        connection = result.get(field)
        if connection is None:
            raise ToolError("UPSTREAM_BAD_RESPONSE", "OpenCTI did not return the requested case collection")
        page = relay_page(connection, variables.get("after"))
        page["data"]["case_id"] = result["id"]
        return page

    def get_case_iocs(self, case_id, limit, cursor):
        validate_page(limit, cursor)
        return self._case_connection(case_id, """
            objects(first: $first, after: $after, types: ["Indicator", "Stix-Cyber-Observable"]) {
                edges { node {
                    ... on StixCoreObject { id standard_id entity_type representative { main } }
                    ... on Indicator { name pattern valid_until revoked x_opencti_score }
                    ... on StixCyberObservable { observable_value x_opencti_score }
                    ... on StixFile { hashes { algorithm hash } }
                } }
                pageInfo { hasNextPage endCursor globalCount }
            }
        """, "objects", {"first": limit, "after": cursor})

    def get_case_tasks(self, case_id):
        tasks = """
            tasks {
                edges { node {
                    id name description due_date status { id template { name } }
                } }
                pageInfo { hasNextPage endCursor globalCount }
            }
        """
        selection = " ".join(
            f"... on {type_name} {{ {tasks} }}"
            for type_name in ("CaseIncident", "CaseRfi", "CaseRft")
        )
        return self._case_connection(case_id, selection, "tasks")

    def get_incident_context(self, incident_id, limit, cursor, sighting_cursor=None):
        validate_page(limit, cursor)
        validate_page(limit, sighting_cursor)
        client = self.factory.create()
        incident = client.incident.read(
            id=text_arg(incident_id, "incident_id", 200),
            customAttributes=_INCIDENT + """
                objectMarking { id definition }
                objectLabel { id value }
                createdBy { id name }
                externalReferences(first: 25) {
                    edges { node { id source_name url external_id } }
                    pageInfo { hasNextPage endCursor }
                }
                containers(first: 25) {
                    edges { node { id entity_type representative { main } } }
                    pageInfo { hasNextPage endCursor }
                }
            """,
        )
        if not incident:
            raise ToolError("NOT_FOUND", "Incident not found or inaccessible")
        items, pagination = unpack_page(client.stix_core_relationship.list(
            fromOrToId=[incident["id"]],
            first=limit, after=cursor, withPagination=True,
            customAttributes="id relationship_type fromId toId description confidence",
        ), cursor)
        sightings, sighting_page = unpack_page(client.stix_sighting_relationship.list(
            fromOrToId=incident["id"], first=limit, after=sighting_cursor, withPagination=True,
            customAttributes="id fromId toId first_seen last_seen attribute_count x_opencti_negative",
        ), sighting_cursor)
        return {"data": {"incident": incident, "relationships": items, "sightings": sightings,
                         "sighting_pagination": sighting_page}, "pagination": pagination}

    def find_related_incidents(self, incident_id, scan_limit):
        validate_page(scan_limit, None)
        api = self.factory.create()
        incident = api.incident.read(id=text_arg(incident_id, "incident_id", 200), customAttributes="id")
        if not incident:
            raise ToolError("NOT_FOUND", "Incident not found or inaccessible")
        root = incident["id"]
        fields = """
            id fromId toId
            from { ... on StixCoreObject { id entity_type parent_types representative { main } } }
            to { ... on StixCoreObject { id entity_type parent_types representative { main } } }
        """
        roots, root_page = unpack_page(api.stix_core_relationship.list(
            fromOrToId=[root], first=scan_limit, withPagination=True, customAttributes=fields,
        ))
        candidates = {}
        iocs = {}

        def candidate(endpoint):
            return candidates.setdefault(endpoint["id"], {
                "incident": endpoint, "direct_relationship_ids": set(), "shared_iocs": {},
            })

        for edge in roots:
            endpoint = edge.get("to") if edge["fromId"] == root else edge.get("from")
            if not endpoint or endpoint["id"] == root:
                continue
            if endpoint["entity_type"] == "Incident":
                candidate(endpoint)["direct_relationship_ids"].add(edge["id"])
            elif (endpoint["entity_type"] == "Indicator"
                  or "Stix-Cyber-Observable" in (endpoint.get("parent_types") or [])):
                iocs.setdefault(endpoint["id"], set()).add(edge["id"])
        shared_page = {"has_next_page": False}
        if iocs:
            shared, shared_page = unpack_page(api.stix_core_relationship.list(
                fromOrToId=list(iocs), first=scan_limit, withPagination=True, customAttributes=fields,
                elementWithTargetTypes=["Incident"],
            ))
            for edge in shared:
                ioc_id = edge["fromId"] if edge["fromId"] in iocs else edge["toId"]
                endpoint = edge.get("to") if edge["fromId"] == ioc_id else edge.get("from")
                if (ioc_id not in iocs or not endpoint or endpoint["id"] == root
                        or endpoint["entity_type"] != "Incident"):
                    continue
                evidence = candidate(endpoint)["shared_iocs"].setdefault(ioc_id, set(iocs[ioc_id]))
                evidence.add(edge["id"])
        items = [{
            "incident": row["incident"],
            "direct_relationship_ids": sorted(row["direct_relationship_ids"]),
            "shared_iocs": [{"id": ioc, "relationship_ids": sorted(ids)}
                            for ioc, ids in sorted(row["shared_iocs"].items())],
        } for row in candidates.values()]
        items.sort(key=lambda row: (-len(row["shared_iocs"]), -len(row["direct_relationship_ids"]),
                                    row["incident"]["id"]))
        return {"data": {"incident_id": root, "items": items, "scan_limit_per_hop": scan_limit,
                         "truncated": root_page["has_next_page"] or shared_page["has_next_page"]}}


class CaseWriteService:
    def __init__(self, write: WriteService):
        self.write = write

    def create(self, entity_type, name, description, marking_ids, dry_run, confirm, idempotency_key=None):
        handler = _CREATE_HANDLERS.get(entity_type)
        if handler is None:
            raise ToolError("INVALID_ARGUMENT", "Unsupported OpenCTI incident or case type")
        name = self.write._validate_text(name)
        if len(name) < 2:
            raise ToolError("INVALID_ARGUMENT", "Name must contain at least two characters")
        if len(description) > 16000:
            raise ToolError("INVALID_ARGUMENT", "Description exceeds 16000 characters")
        markings = self.write._validate_markings(marking_ids)
        if idempotency_key is not None:
            idempotency_key = self.write._validate_text(idempotency_key, 128)
        self.write._authorize(dry_run, confirm)
        if dry_run:
            return {"status": "dry_run", "entity_type": entity_type, "name": name,
                    "description": description, "marking_ids": markings}
        def create():
            api = self.write.factory.create()
            self.write._verify_markings(api, markings)
            result = getattr(api, handler).create(
                name=name, description=description, objectMarking=markings, update=False,
            )
            return self.write._result(result, f"create_{handler}")

        return self.write.idempotency.run(
            f"create_{handler}", idempotency_key, (name, description, tuple(sorted(markings))), create,
        )

    def set_status(self, entity_id, status_id, entity_types, dry_run, confirm):
        return self.write.set_entity_status(
            entity_id, status_id, dry_run, confirm, allowed_types=entity_types,
        )

    @staticmethod
    def _read_case(api, case_id):
        case = api.stix_domain_object.read(id=case_id, customAttributes="id entity_type")
        if not case or case.get("entity_type") not in CASE_TYPES:
            raise ToolError("NOT_FOUND", "Case not found or inaccessible")
        return case

    @staticmethod
    def _add_reference(api, case_id, target_id, relationship_type):
        response = api.query("""
            mutation AddCaseReference($id: ID!, $input: StixRefRelationshipAddInput!) {
                stixCoreObjectEdit(id: $id) { relationAdd(input: $input) { id } }
            }
        """, {"id": case_id, "input": {"toId": target_id, "relationship_type": relationship_type}})
        reference = (response["data"]["stixCoreObjectEdit"] or {}).get("relationAdd")
        if not reference or not reference.get("id"):
            raise ToolError("UNCONFIRMED", "OpenCTI did not confirm the case reference")
        return reference["id"]

    def assign_case(self, case_id, assignee_id, dry_run, confirm):
        case_id = self.write._validate_id(case_id)
        assignee_id = self.write._validate_id(assignee_id)
        self.write._authorize(dry_run, confirm)
        plan = {"case_id": case_id, "assignee_id": assignee_id}
        if dry_run:
            return {"status": "dry_run", **plan}
        api = self.write.factory.create()
        case = self._read_case(api, case_id)
        reference = self._add_reference(api, case["id"], assignee_id, "object-assignee")
        return {**plan, "status": "assigned", "relationship_id": reference}

    def create_case_task(
        self, case_id, name, description, marking_ids, due_date, dry_run, confirm,
        existing_task_id=None, idempotency_key=None,
    ):
        case_id = self.write._validate_id(case_id)
        if existing_task_id is not None:
            existing_task_id = self.write._validate_id(existing_task_id)
            if idempotency_key is not None:
                raise ToolError("INVALID_ARGUMENT", "Use idempotency_key only when creating a task")
        if idempotency_key is not None:
            idempotency_key = self.write._validate_text(idempotency_key, 128)
        name = self.write._validate_text(name)
        if len(name) < 2 or len(description) > 16000:
            raise ToolError("INVALID_ARGUMENT", "Expected a name of at least two characters and a description up to 16000")
        markings = self.write._validate_markings(marking_ids)
        due = self.write._parse_datetime(due_date)
        self.write._authorize(dry_run, confirm)
        plan = {"case_id": case_id, "existing_task_id": existing_task_id, "name": name,
                "marking_ids": markings, "due_date": due.isoformat() if due else None}
        if dry_run:
            return {"status": "dry_run", **plan}

        if existing_task_id:
            api = self.write.factory.create()
            case = self._read_case(api, case_id)
            task = api.task.read(id=existing_task_id, customAttributes="id")
            if not task:
                raise ToolError("NOT_FOUND", "Existing task not found or inaccessible")
            response = api.query("""
                mutation LinkExistingTask($id: ID!, $input: StixRefRelationshipAddInput!) {
                    taskRelationAdd(id: $id, input: $input) { id }
                }
            """, {"id": task["id"], "input": {"toId": case["id"], "relationship_type": "object"}})
            reference = response["data"]["taskRelationAdd"]
            if not reference or not reference.get("id"):
                return {**plan, "status": "link_unconfirmed", "task_id": task["id"]}
            return {**plan, "status": "linked", "task_id": task["id"], "relationship_id": reference["id"]}

        def create():
            api = self.write.factory.create()
            case = self._read_case(api, case_id)
            self.write._verify_markings(api, markings)
            task = api.task.create(
                name=name, description=description, objectMarking=markings,
                due_date=plan["due_date"], objects=[case["id"]], update=False,
            )
            self.write._result(task, "create_case_task")
            return {**plan, "status": "linked", "task_id": task["id"]}

        return self.write.idempotency.run(
            "create_case_task", idempotency_key,
            (case_id, name, description, tuple(sorted(markings)), plan["due_date"]), create,
        )
