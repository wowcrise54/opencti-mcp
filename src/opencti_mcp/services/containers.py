import base64
from urllib.parse import quote

from opencti_mcp.core.common import ToolError, text_arg, validate_page
from opencti_mcp.core.pagination import relay_page
from opencti_mcp.services.intelligence import REPORT_FIELDS


MAX_FILE_BYTES = 1024 * 1024


class ContainerService:
    def __init__(self, factory):
        self.factory = factory

    def report(self, report_id):
        report = self.factory.create().report.read(
            id=text_arg(report_id, "report_id", 200),
            customAttributes=REPORT_FIELDS + " description content report_types",
        )
        if not report:
            raise ToolError("NOT_FOUND", "Report not found or inaccessible")
        return {"data": report}

    def objects(self, report_id, limit, cursor, types=None):
        validate_page(limit, cursor)
        variables = {"id": text_arg(report_id, "report_id", 200), "first": limit,
                     "after": cursor, "types": list(types) if types is not None else None}
        result = self.factory.create().query("""
            query ReportObjects($id: String!, $first: Int!, $after: ID, $types: [String]) {
                container(id: $id) {
                    id entity_type
                    objects(first: $first, after: $after, types: $types) {
                        edges { node {
                            ... on BasicObject { id entity_type }
                            ... on BasicRelationship { id entity_type }
                            ... on StixCoreObject { standard_id representative { main } }
                            ... on Indicator { name pattern pattern_type valid_until revoked }
                            ... on StixCyberObservable { observable_value }
                            ... on AttackPattern { name x_mitre_id }
                        } }
                        pageInfo { hasNextPage endCursor }
                    }
                }
            }
        """, variables)["data"]["container"]
        if not result or result["entity_type"] != "Report":
            raise ToolError("NOT_FOUND", "Report not found or inaccessible")
        page = relay_page(result["objects"], cursor)
        page["data"]["report_id"] = result["id"]
        return page

    @staticmethod
    def _files(api, entity_id, limit, cursor):
        validate_page(limit, cursor)
        result = api.query("""
            query EntityFiles($id: String!, $first: Int!, $after: ID) {
                stixCoreObject(id: $id) {
                    id
                    importFiles(first: $first, after: $after) {
                        edges { node { id name size metaData { mimetype } } }
                        pageInfo { hasNextPage endCursor }
                    }
                }
            }
        """, {"id": text_arg(entity_id, "entity_id", 200), "first": limit,
              "after": cursor})["data"]["stixCoreObject"]
        if not result:
            raise ToolError("NOT_FOUND", "Entity not found or inaccessible")
        return relay_page(result["importFiles"], cursor)

    def files(self, entity_id, limit, cursor):
        return self._files(self.factory.create(), entity_id, limit, cursor)

    def file_content(self, entity_id, file_id, cursor):
        api = self.factory.create()
        page = self._files(api, entity_id, 100, cursor)
        file_id = text_arg(file_id, "file_id", 2048)
        entry = next((item for item in page["data"]["items"] if item["id"] == file_id), None)
        if entry is None:
            raise ToolError("NOT_FOUND", "File not found on the specified entity file page")
        if entry.get("size") and int(entry["size"]) > MAX_FILE_BYTES:
            raise ToolError("FILE_TOO_LARGE", "File exceeds the 1 MiB download limit")
        segments = file_id.split("/")
        if any(segment in ("", ".", "..") or "\\" in segment for segment in segments):
            raise ToolError("INVALID_ARGUMENT", "Invalid OpenCTI storage identifier")
        path = "/".join(quote(segment, safe="") for segment in segments)
        content = bytearray()
        with api.session.get(
            f"{api.base_url}/storage/get/{path}", headers=api.request_headers, verify=api.ssl_verify,
            cert=api.cert, proxies=api.proxies, timeout=api.session_requests_timeout,
            stream=True, allow_redirects=False,
        ) as response:
            if response.status_code != 200:
                raise ToolError("FILE_UNAVAILABLE", "OpenCTI did not return the file")
            for chunk in response.iter_content(chunk_size=65536):
                if len(content) + len(chunk) > MAX_FILE_BYTES:
                    raise ToolError("FILE_TOO_LARGE", "File exceeds the 1 MiB download limit")
                content.extend(chunk)
        return {"data": {**entry, "encoding": "base64", "content": base64.b64encode(content).decode("ascii")}}

class ContainerWriteService:
    def __init__(self, write):
        self.write = write

    def _ids(self, values, minimum=1):
        if not minimum <= len(values) <= self.write.policy.max_bulk:
            raise ToolError("BATCH_LIMIT", "Invalid number of referenced objects")
        return list(dict.fromkeys(self.write._validate_id(value) for value in values))

    def create(self, kind, object_ids, marking_ids, dry_run, confirm, **fields):
        self.write._authorize(dry_run, confirm)
        objects = self._ids(object_ids, minimum=0 if kind == "grouping" else 1)
        markings = self.write._validate_markings(marking_ids)
        if dry_run:
            return {"status": "dry_run", "object_ids": objects, "marking_ids": markings, "fields": fields}
        api = self.write.factory.create()
        self.write._verify_markings(api, markings)
        result = getattr(api, kind).create(objects=objects, objectMarking=markings, update=False, **fields)
        return self.write._result(result, f"create_{kind}")

    def update_report(self, report_id, patch, dry_run, confirm):
        report_id = self.write._validate_id(report_id)
        self.write._authorize(dry_run, confirm)
        if not patch:
            raise ToolError("INVALID_ARGUMENT", "Provide at least one report field to update")
        if dry_run:
            return {"status": "dry_run", "report_id": report_id, "patch": patch}
        api = self.write.factory.create()
        report = api.report.read(id=report_id, customAttributes="id")
        if not report:
            raise ToolError("NOT_FOUND", "Report not found or inaccessible")
        result = api.query("""
            mutation UpdateReport($id: ID!, $input: [EditInput!]!) {
                stixDomainObjectEdit(id: $id) { fieldPatch(input: $input) { id standard_id entity_type } }
            }
        """, {"id": report["id"], "input": [
            {"key": field, "value": [value]} for field, value in patch.items()
        ]})["data"]["stixDomainObjectEdit"]
        return self.write._result((result or {}).get("fieldPatch"), "update_report")

    def change_objects(self, container_id, object_ids, remove, dry_run, confirm):
        container_id = self.write._validate_id(container_id)
        ids = self._ids(object_ids)
        self.write._authorize(dry_run, confirm)
        if dry_run:
            return {"status": "dry_run", "container_id": container_id, "object_ids": ids}
        api = self.write.factory.create()
        container = api.query(
            "query ContainerType($id: String!) { container(id: $id) { id } }",
            {"id": container_id},
        )["data"]["container"]
        if not container:
            raise ToolError("NOT_FOUND", "Container not found or inaccessible")
        items = []
        for object_id in ids:
            try:
                if remove:
                    result = api.query("""
                        mutation UnlinkObject($id: ID!, $toId: StixRef!) {
                            stixCoreObjectEdit(id: $id) {
                                relationDelete(toId: $toId, relationship_type: "object") { id }
                            }
                        }
                    """, {"id": container["id"], "toId": object_id})
                    field = "relationDelete"
                else:
                    result = api.query("""
                        mutation LinkObject($id: ID!, $input: StixRefRelationshipAddInput!) {
                            stixCoreObjectEdit(id: $id) { relationAdd(input: $input) { id } }
                        }
                    """, {"id": container["id"], "input": {
                        "toId": object_id, "relationship_type": "object",
                    }})
                    field = "relationAdd"
                confirmed = bool(((result["data"]["stixCoreObjectEdit"] or {}).get(field) or {}).get("id"))
            except Exception:
                confirmed = False
            items.append({"id": object_id, "status": "confirmed" if confirmed else "unconfirmed"})
        return {"container_id": container["id"], "items": items,
                "complete": all(item["status"] == "confirmed" for item in items)}
