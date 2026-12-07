from opencti_mcp.services.vulnerabilities import priority


def test_priority_preserves_missing_data_and_uses_kev():
    assert priority({})["priority"] == "unknown"
    assert priority({"x_opencti_cisa_kev": True})["priority"] == "critical"
    assert priority({"x_opencti_cvss_v4_base_score": 9.5,
                     "x_opencti_cvss_base_score": 6.5})["cvss_version"] == "4.0"
