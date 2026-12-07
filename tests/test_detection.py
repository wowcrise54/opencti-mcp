from opencti_mcp.services.detection import rule_status


def test_invalid_or_expired_rules_do_not_prove_coverage():
    assert rule_status({"pattern": "x", "valid_until": "yesterday"}) == "unknown"
    assert rule_status({"pattern": "x", "valid_until": "2000-01-01T00:00:00Z"}) == "inactive"
    assert rule_status({"pattern": "x", "revoked": True}) == "inactive"
    assert rule_status({"pattern": "x", "valid_from": "2999-01-01T00:00:00Z"}) == "inactive"
    assert rule_status({"pattern": ""}) == "unknown"

def test_sigma_validation_reports_structure_and_rejects_malformed_yaml():
    from opencti_mcp.services.detection import validate_rule

    sigma = "title: Test\nlogsource: {category: process_creation}\ndetection: {selection: {Image: test.exe}, condition: selection}"
    assert validate_rule(sigma, "sigma")["data"]["valid"] is True
    assert validate_rule("[", "sigma")["data"]["valid"] is False

def test_sigma_indicator_preview_uses_its_own_pattern_type():
    from unittest.mock import Mock

    from opencti_mcp.services.write import WriteService

    factory = Mock()
    result = WriteService(factory).create_indicator(
        "Detection", "title: Test\nlogsource: {category: process_creation}\ndetection: {selection: {Image: test.exe}, condition: selection}",
        "StixFile", ["marking"], pattern_type="sigma",
    )
    assert result["pattern_type"] == "sigma"
    assert result["pattern_version"] is None
    factory.create.assert_not_called()
