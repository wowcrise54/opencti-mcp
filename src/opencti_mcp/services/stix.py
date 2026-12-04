import json
from datetime import datetime, timezone
from uuid import UUID, uuid4

from stix2 import parse
from stix2.exceptions import STIXError

from opencti_mcp.core.common import ToolError, execute, filter_group, gte, text_arg, unpack_page, validate_page
from opencti_mcp.core.pagination import relay_page


def export_stix_ids(client, ids, *, generic_lookup=False):
    objects = {}
    missing = []
    for start in range(0, len(ids), 10):
        variables = {f"id{i}": value for i, value in enumerate(ids[start:start + 10])}
        args = ", ".join(f"${key}: String!" for key in variables)
        fields = "\n".join(f"""{key}: stixCoreObjectOrStixCoreRelationship(id: ${key}) {{
            ... on StixCoreObject {{ toStix(version: stix_2_1) }}
            ... on StixCoreRelationship {{ toStix(version: stix_2_1) }}
        }}""" for key in variables)
        response = client.query(f"query ExportStix({args}) {{ {fields} }}", variables)
        if response.get("errors") or not isinstance(response.get("data"), dict):
            raise ToolError("UPSTREAM_BAD_RESPONSE", "OpenCTI did not return the requested STIX data")
        documents = {key: (response["data"].get(key) or {}).get("toStix") for key in variables}
        unresolved = {key: value for key, value in variables.items() if not documents[key]}
        if generic_lookup and unresolved:
            fallback_args = ", ".join(f"${key}: String!" for key in unresolved)
            fallback_fields = "\n".join(f"{key}: stix(id: ${key})" for key in unresolved)
            fallback = client.query(
                f"query ExportOtherStix({fallback_args}) {{ {fallback_fields} }}", unresolved,
            )
            if fallback.get("errors") or not isinstance(fallback.get("data"), dict):
                raise ToolError("UPSTREAM_BAD_RESPONSE", "OpenCTI did not return the additional STIX data")
            documents.update({key: fallback["data"].get(key) for key in unresolved})
        for key, requested_id in variables.items():
            raw = documents[key]
            if not raw:
                missing.append(requested_id)
                continue
            try:
                obj = json.loads(raw)
                objects[obj["id"]] = obj
            except (ValueError, KeyError, TypeError) as error:
                raise ToolError("UPSTREAM_BAD_RESPONSE", "Invalid STIX from OpenCTI") from error
    return {"type": "bundle", "id": f"bundle--{uuid4()}", "objects": list(objects.values())}, missing


class StixService:
    def __init__(self, factory):
        self.factory = factory

    def list_sharing(self, field, search, limit, cursor):
        if field not in {"taxiiCollections", "streamCollections", "feeds"}:
            raise ToolError("INVALID_ARGUMENT", "Unsupported OpenCTI sharing catalog")
        validate_page(limit, cursor)
        variables = {"first": limit, "after": cursor,
                     "search": text_arg(search, "search", 256) if search is not None else None}
        response = self.factory.create().query(f"""
            query SharingCatalog($first: Int!, $after: ID, $search: String) {{
                {field}(first: $first, after: $after, search: $search) {{
                    edges {{ node {{ id name }} }}
                    pageInfo {{ hasNextPage endCursor globalCount }}
                }}
            }}
        """, variables)
        connection = response["data"].get(field)
        if connection is None:
            raise ToolError("UPSTREAM_BAD_RESPONSE", "OpenCTI returned no sharing catalog")
        return relay_page(connection, cursor)

    def delta(self, since, until, limit, cursor, section="entities"):
        validate_page(limit, cursor)
        if cursor is not None and until is None:
            raise ToolError("INVALID_ARGUMENT", "Reuse the returned until timestamp with the cursor")
        try:
            start = datetime.fromisoformat(since)
            end = datetime.fromisoformat(until) if until is not None else datetime.now(timezone.utc)
            if start.utcoffset() is None or end.utcoffset() is None or start >= end:
                raise ValueError
        except ValueError:
            raise ToolError("INVALID_ARGUMENT", "Expected an increasing ISO 8601 window with timezones")
        start, end = start.astimezone(timezone.utc).isoformat(), end.astimezone(timezone.utc).isoformat()
        collections = {
            "entities": ("stix_core_object", "updated_at", ""),
            "relationships": ("stix_core_relationship", "created_at", "fromId toId relationship_type"),
            "sightings": ("stix_sighting_relationship", "created_at", "fromId toId first_seen last_seen"),
        }
        if section not in collections:
            raise ToolError("INVALID_ARGUMENT", "Unsupported intelligence delta section")
        resource, ordering, extra_fields = collections[section]
        api = self.factory.create()
        rows, page = unpack_page(getattr(api, resource).list(
            filters=filter_group(gte("updated_at", start), {
                "key": ["updated_at"], "values": [end], "operator": "lt", "mode": "and",
            }),
            first=limit, after=cursor, withPagination=True, orderBy=ordering, orderMode="asc",
            customAttributes=f"id standard_id entity_type updated_at representative {{ main }} {extra_fields}",
        ))
        if page["has_next_page"] and (not page["next_cursor"] or page["next_cursor"] == cursor):
            raise ToolError("INVALID_PAGINATION", "OpenCTI did not advance the delta cursor")
        return {"data": {"items": rows, "section": section, "since": start, "until": end,
                         "next_since": None if page["has_next_page"] else end},
                "pagination": page}

    def validate_bundle(self, bundle, *, allow_opencti_extensions=False):
        issues = []
        objects = bundle.get("objects")
        try:
            prefix, identifier = bundle.get("id", "").split("--", 1)
            if prefix != "bundle" or UUID(identifier).version != 4 or bundle.get("type") != "bundle":
                raise ValueError
        except (ValueError, AttributeError):
            issues.append({"code": "INVALID_BUNDLE", "message": "Expected a STIX bundle UUIDv4 ID"})
        if not isinstance(objects, list) or not 1 <= len(objects) <= 500:
            issues.append({"code": "INVALID_OBJECT_COUNT", "message": "Expected 1 to 500 objects"})
            return {"data": {"valid": False, "issues": issues}}
        if len(json.dumps(bundle, ensure_ascii=False).encode("utf-8")) > 2_000_000:
            issues.append({"code": "BUNDLE_TOO_LARGE", "message": "Bundle exceeds 2 MB"})
            return {"data": {"valid": False, "issues": issues}}
        seen = set()
        for index, obj in enumerate(objects):
            if not isinstance(obj, dict) or not isinstance(obj.get("id"), str):
                issues.append({"code": "INVALID_OBJECT", "index": index})
                continue
            if obj["id"] in seen:
                issues.append({"code": "DUPLICATE_ID", "index": index, "id": obj["id"]})
                continue
            seen.add(obj["id"])
            try:
                if obj.get("type") == "bundle" or obj.get("spec_version", "2.1") != "2.1":
                    raise ValueError
                parsed = parse(obj, version="2.1", allow_custom=allow_opencti_extensions)
                if isinstance(parsed, dict):
                    # The parser passes unregistered types through as unvalidated dicts.
                    raise ValueError
            except (STIXError, ValueError, TypeError):
                issues.append({"code": "INVALID_OBJECT", "index": index, "id": obj["id"]})
        return {"data": {"valid": not issues, "issues": issues, "object_count": len(objects)}}

    def import_bundle(self, write, bundle, dry_run, confirm, *, allow_opencti_extensions=False):
        report = self.validate_bundle(bundle, allow_opencti_extensions=allow_opencti_extensions)["data"]
        if not report["valid"]:
            raise ToolError("INVALID_STIX_BUNDLE", "Bundle validation failed. Call validate_stix_bundle for details")
        write._authorize(dry_run, confirm)
        if dry_run:
            return {"data": {"status": "dry_run", **report}}
        payload = {key: bundle[key] for key in ("id", "type", "objects")}
        requested = {obj["id"] for obj in payload["objects"]}
        imported, failed = self.factory.create().stix2.import_bundle(payload, update=False)
        unconfirmed = sorted(requested - {item["id"] for item in imported})
        return {"data": {"status": "partial" if failed or unconfirmed else "imported",
                         "imported": imported, "failed_count": len(failed),
                         "unconfirmed_ids": unconfirmed}}

    def import_iocs(self, write, items, marking_ids, dry_run, confirm):
        if not 1 <= len(items) <= write.policy.max_bulk:
            raise ToolError("INVALID_ARGUMENT", f"Expected 1 to {write.policy.max_bulk} IoCs")
        write._authorize(dry_run, confirm)
        marking_ids = write._validate_markings(marking_ids)
        planned = {}
        for item in items:
            preview = write.create_observable(
                item["observable_type"], item["value"], marking_ids, dry_run=True,
            )
            planned[(preview["observable_type"], preview["value"])] = preview
        if dry_run:
            return {"data": {"status": "dry_run", "items": list(planned.values())}}
        api = write.factory.create()
        write._verify_markings(api, marking_ids)
        results = []
        for observable_type, value in planned:
            result = execute(lambda: {"data": write._create_observable(
                api, observable_type, value, marking_ids,
            )})
            results.append({"observable_type": observable_type, "value": value,
                            "result": result["data"], "error": result["error"]})
        return {"data": {"status": "partial" if any(item["error"] for item in results) else "imported",
                         "items": results}}

    @staticmethod
    def _ids(entity_ids):
        if not 1 <= len(entity_ids) <= 100:
            raise ToolError("INVALID_ARGUMENT", "Expected 1 to 100 entity IDs")
        return list(dict.fromkeys(text_arg(value, "entity_id", 200) for value in entity_ids))

    def export_entities(self, entity_ids):
        ids = self._ids(entity_ids)
        bundle, missing = export_stix_ids(self.factory.create(), ids, generic_lookup=True)
        return {"data": {"bundle": bundle, "missing_ids": missing}}

    def export_bundle(self, entity_ids, relationship_limit, cursor):
        ids = self._ids(entity_ids)
        validate_page(relationship_limit, cursor)
        api = self.factory.create()
        relationships, page = unpack_page(api.stix_core_relationship.list(
            fromId=ids, toId=ids, first=relationship_limit, after=cursor, withPagination=True,
            customAttributes="id fromId toId",
        ))
        relationship_ids = [row["id"] for row in relationships]
        bundle, missing = export_stix_ids(api, list(dict.fromkeys(ids + relationship_ids)), generic_lookup=True)
        return {"data": {"bundle": bundle, "missing_ids": missing,
                         "relationship_ids": relationship_ids}, "pagination": page}

    def export_container(self, container_id, limit, cursor):
        validate_page(limit, cursor)
        api = self.factory.create()
        response = api.query("""
            query ExportContainer($id: String!, $first: Int!, $after: ID) {
                container(id: $id) {
                    id
                    objects(first: $first, after: $after) {
                        edges { node {
                            ... on BasicObject { id }
                            ... on BasicRelationship { id }
                        } }
                        pageInfo { hasNextPage endCursor }
                    }
                }
            }
        """, {"id": text_arg(container_id, "container_id", 200), "first": limit, "after": cursor})
        container = response["data"]["container"]
        if not container:
            raise ToolError("NOT_FOUND", "Container not found or inaccessible")
        page = relay_page(container["objects"], cursor)
        ids = [node["id"] for node in page["data"]["items"] if node.get("id")]
        bundle, missing = export_stix_ids(api, list(dict.fromkeys([container["id"], *ids])), generic_lookup=True)
        return {"data": {"bundle": bundle, "missing_ids": missing, "container_id": container["id"]},
                "pagination": page["pagination"]}
