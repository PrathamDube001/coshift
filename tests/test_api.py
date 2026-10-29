"""Tests for the Kimiko Web Playground API (``api/app.py``)."""

from __future__ import annotations

from pathlib import Path

import pytest
from fastapi.testclient import TestClient

import api.app as api_app
from api.app import (
    DEFAULT_ENABLED_RULES,
    MAX_AST_DEPTH,
    MAX_AST_NODES,
    MAX_REQUEST_BYTES,
    MAX_SOURCE_BYTES,
    MAX_SOURCE_LINES,
    AnalyzeRequest,
    app,
    create_app,
)

client = TestClient(app)


SAFE_CODE = "result = []\nfor x in items:\n    result.append(x * 2)\n"

MIXED_CODE = (
    "result = []\n"
    "for x in items:\n"
    "    result.append(x * 2)\n"
    "d = {'a': 1}\n"
    "key = 'a'\n"
    "if key in d:\n"
    "    val = d[key]\n"
    "else:\n"
    "    val = 0\n"
    "result2 = []\n"
    "for y in items:\n"
    "    result2.append(y)\n"
    "print(y)\n"
)


class TestAnalyzeRequestModel:
    """Tests for the request model defaults."""

    def test_default_enabled_rules_are_the_proven_subset(self):
        request = AnalyzeRequest(code="x = 1")
        assert request.enabled_rules == DEFAULT_ENABLED_RULES
        assert request.enabled_rules == ["LOOP_TO_COMP", "DICT_GET", "LIST_TO_SET_IN"]
        assert "IDENTITY_COMPARE" not in request.enabled_rules
        assert "DICT_COMP" not in request.enabled_rules

    def test_enabled_rules_override(self):
        request = AnalyzeRequest(code="x = 1", enabled_rules=["DICT_GET"])
        assert request.enabled_rules == ["DICT_GET"]

    def test_extra_fields_are_rejected(self):
        response = client.post("/api/analyze", json={"code": "x = 1", "extra": True})
        assert response.status_code == 422


class TestHealthEndpoints:
    def test_health_is_only_a_liveness_probe(self):
        response = client.get("/api/health")
        assert response.status_code == 200
        body = response.json()
        assert body["status"] == "ok"
        assert "version" in body
        assert "analysis_ready" not in body

    def test_readiness_reports_the_actual_allowlist(self):
        response = client.get("/api/ready")
        assert response.status_code == 200
        body = response.json()
        assert body["status"] == "ready"
        assert body["analysis_ready"] is True
        assert body["enabled_rules"] == ["LOOP_TO_COMP", "DICT_GET", "LIST_TO_SET_IN"]
        assert set(body["disabled_rules"]) == {
            "SET_COMP",
            "DICT_COMP",
            "ANY_ALL_LOOP",
            "IDENTITY_COMPARE",
        }


class TestAnalyzeEndpoint:
    def test_response_shape_is_the_existing_four_field_contract(self):
        response = client.post("/api/analyze", json={"code": SAFE_CODE})
        assert response.status_code == 200
        body = response.json()
        assert set(body.keys()) == {"transformed_code", "diff", "applied", "blocked"}
        assert isinstance(body["transformed_code"], str)
        assert isinstance(body["diff"], str)
        assert isinstance(body["applied"], list)
        assert isinstance(body["blocked"], list)

    def test_applies_loop_to_comprehension(self):
        response = client.post("/api/analyze", json={"code": SAFE_CODE})
        body = response.json()
        assert "result = [x * 2 for x in items]" in body["transformed_code"]
        assert "for x in items:" not in body["transformed_code"]
        assert body["diff"] != ""
        assert len(body["applied"]) == 1
        entry = body["applied"][0]
        assert entry["rule"] == "LOOP_TO_COMP"
        assert entry["line"] == 1
        assert isinstance(entry["description"], str) and entry["description"]
        assert body["blocked"] == []

    def test_applies_dict_get(self):
        code = "d = {'a': 1}\nkey = 'a'\nif key in d:\n    val = d[key]\nelse:\n    val = 0\n"
        body = client.post("/api/analyze", json={"code": code}).json()
        assert "val = d.get(key, 0)" in body["transformed_code"]
        assert body["applied"][0]["rule"] == "DICT_GET"

    def test_dict_literal_default_returns_a_result_not_a_500(self):
        code = (
            "d = {'a': 1}\n"
            "key = 'a'\n"
            "if key in d:\n"
            "    val = d[key]\n"
            "else:\n"
            "    val = {'a': 1}\n"
        )
        response = client.post("/api/analyze", json={"code": code})
        assert response.status_code == 200
        body = response.json()
        assert "val = d.get(key, {'a': 1})" in body["transformed_code"]
        assert body["applied"][0]["rule"] == "DICT_GET"

    def test_enabled_rules_filters_candidates(self):
        code = (
            "result = []\n"
            "for x in items:\n"
            "    result.append(x * 2)\n"
            "if 3 in [1, 2, 3]:\n"
            "    pass\n"
        )
        body = client.post(
            "/api/analyze",
            json={"code": code, "enabled_rules": ["LIST_TO_SET_IN"]},
        ).json()

        assert [entry["rule"] for entry in body["applied"]] == ["LIST_TO_SET_IN"]
        # The disabled loop rule must not be applied.
        assert "for x in items:" in body["transformed_code"]
        assert "3 in {1, 2, 3}" in body["transformed_code"]

    def test_empty_enabled_rules_applies_nothing(self):
        body = client.post(
            "/api/analyze", json={"code": SAFE_CODE, "enabled_rules": []}
        ).json()
        assert body["applied"] == []
        assert body["blocked"] == []
        assert body["transformed_code"] == SAFE_CODE
        assert body["diff"] == ""

    def test_lowercase_rule_values_accepted(self):
        body = client.post(
            "/api/analyze",
            json={"code": SAFE_CODE, "enabled_rules": ["loop_to_comprehension"]},
        ).json()
        assert [entry["rule"] for entry in body["applied"]] == ["LOOP_TO_COMP"]

    def test_unknown_rule_returns_422(self):
        response = client.post(
            "/api/analyze",
            json={"code": SAFE_CODE, "enabled_rules": ["NOT_A_RULE"]},
        )
        assert response.status_code == 422
        assert "Unknown rule" in response.json()["detail"]

    @pytest.mark.parametrize(
        "rule",
        ["SET_COMP", "DICT_COMP", "ANY_ALL_LOOP", "IDENTITY_COMPARE"],
    )
    def test_disabled_rules_are_rejected_explicitly(self, rule: str):
        response = client.post(
            "/api/analyze",
            json={"code": SAFE_CODE, "enabled_rules": [rule]},
        )
        assert response.status_code == 422
        detail = response.json()["detail"]
        assert rule in detail
        assert "disabled" in detail.lower()

    def test_disabled_rule_rejects_the_whole_request(self):
        response = client.post(
            "/api/analyze",
            json={
                "code": SAFE_CODE,
                "enabled_rules": ["LOOP_TO_COMP", "IDENTITY_COMPARE"],
            },
        )
        assert response.status_code == 422
        assert "IDENTITY_COMPARE" in response.json()["detail"]

    def test_blocked_reports_hazard(self):
        code = (
            "result = []\n"
            "for x in items:\n"
            "    result.append(x)\n"
            "print(x)\n"
        )
        body = client.post("/api/analyze", json={"code": code}).json()
        assert body["applied"] == []
        assert body["transformed_code"] == code
        assert body["diff"] == ""
        assert len(body["blocked"]) == 1
        blocked = body["blocked"][0]
        assert blocked["rule"] == "LOOP_TO_COMP"
        assert blocked["line"] == 1
        assert blocked["hazard"] == "SCOPE_LEAK"
        assert "x" in blocked["description"]

    def test_unproven_mapping_is_blocked_without_changing_source(self):
        code = (
            "d = CustomMapping()\n"
            "if key in d:\n"
            "    val = d[key]\n"
            "else:\n"
            "    val = 0\n"
        )
        body = client.post("/api/analyze", json={"code": code}).json()

        assert body["applied"] == []
        assert body["transformed_code"] == code
        assert body["blocked"][0]["rule"] == "DICT_GET"
        assert body["blocked"][0]["hazard"] == "MAPPING_TYPE_UNPROVEN"

    def test_unknown_membership_left_operand_is_blocked(self):
        code = "if x in [1, 2, 3]:\n    pass\n"
        body = client.post("/api/analyze", json={"code": code}).json()

        assert body["applied"] == []
        assert body["transformed_code"] == code
        assert body["blocked"][0]["rule"] == "LIST_TO_SET_IN"
        assert body["blocked"][0]["hazard"] == "UNHASHABLE_LEFT_OPERAND"

    def test_custom_key_behavior_is_blocked_without_changing_source(self):
        code = (
            "class Key:\n"
            "    def __hash__(self):\n"
            "        return 1\n"
            "\n"
            "    def __eq__(self, other):\n"
            "        return self is other\n"
            "\n"
            "key = Key()\n"
            "d = {'a': 1}\n"
            "if key in d:\n"
            "    val = d[key]\n"
            "else:\n"
            "    val = 0\n"
        )
        body = client.post("/api/analyze", json={"code": code}).json()

        assert body["applied"] == []
        assert body["transformed_code"] == code
        assert body["blocked"][0]["rule"] == "DICT_GET"
        assert body["blocked"][0]["hazard"] == "KEY_BEHAVIOR_UNPROVEN"

    def test_mixed_safe_and_blocked(self):
        body = client.post("/api/analyze", json={"code": MIXED_CODE}).json()
        applied_rules = {entry["rule"] for entry in body["applied"]}
        blocked_rules = {entry["rule"] for entry in body["blocked"]}
        assert "LOOP_TO_COMP" in applied_rules
        assert "DICT_GET" in applied_rules
        assert blocked_rules == {"LOOP_TO_COMP"}
        # Applied results are sorted by line number.
        lines = [entry["line"] for entry in body["applied"]]
        assert lines == sorted(lines)

    def test_empty_source_is_a_clear_noop(self):
        response = client.post("/api/analyze", json={"code": ""})
        assert response.status_code == 200
        assert response.json() == {
            "transformed_code": "",
            "diff": "",
            "applied": [],
            "blocked": [],
        }

    def test_overlapping_candidates_only_report_the_actual_change(self):
        code = (
            "result = []\n"
            "for x in items:\n"
            "    if 3 in [1, 2, 3]:\n"
            "        result.append(x)\n"
        )
        body = client.post("/api/analyze", json={"code": code}).json()

        assert [entry["rule"] for entry in body["applied"]] == ["LOOP_TO_COMP"]
        assert "{1, 2, 3}" not in body["transformed_code"]
        assert [entry["rule"] for entry in body["blocked"]] == ["LIST_TO_SET_IN"]
        assert body["blocked"][0]["hazard"] == "UNVERIFIED"
        assert "overlap" in body["blocked"][0]["description"].lower()

    def test_identity_compare_is_not_applied_by_default(self):
        code = "result = value == None\n"
        body = client.post("/api/analyze", json={"code": code}).json()
        assert body["transformed_code"] == code
        assert body["applied"] == []
        assert body["blocked"] == []
        assert body["diff"] == ""

    def test_comments_and_line_endings_are_preserved(self):
        code = (
            "# before\r\n"
            "result = []\r\n"
            "for x in items:\r\n"
            "    result.append(x * 2)\r\n"
            "# after\r\n"
        )
        body = client.post("/api/analyze", json={"code": code}).json()
        assert body["transformed_code"] == (
            "# before\r\n"
            "result = [x * 2 for x in items]\r\n"
            "# after\r\n"
        )

    def test_syntax_error_returns_400(self):
        response = client.post("/api/analyze", json={"code": "def broken(:\n    pass"})
        assert response.status_code == 400
        assert "syntax" in response.json()["detail"].lower()

    def test_missing_code_returns_422(self):
        response = client.post("/api/analyze", json={})
        assert response.status_code == 422

    def test_malformed_json_returns_422(self):
        response = client.post(
            "/api/analyze",
            content=b"{not json",
            headers={"Content-Type": "application/json"},
        )
        assert response.status_code == 422
        assert "invalid request" in response.json()["detail"].lower()

    def test_source_size_limit_returns_413(self):
        code = "x = '" + ("a" * MAX_SOURCE_BYTES) + "'\n"
        response = client.post("/api/analyze", json={"code": code})
        assert response.status_code == 413
        assert "512" in response.json()["detail"]

    def test_supported_large_source_is_analyzed_not_rejected(self):
        code = "\n".join(f"value_{index} = {index}" for index in range(MAX_SOURCE_LINES))
        response = client.post("/api/analyze", json={"code": code})

        assert response.status_code == 200
        body = response.json()
        assert body["applied"] == []
        assert body["blocked"] == []
        assert body["transformed_code"] == code

    def test_line_limit_returns_413(self):
        code = "x = 1\n" * (MAX_SOURCE_LINES + 1)
        response = client.post("/api/analyze", json={"code": code})
        assert response.status_code == 413
        assert str(MAX_SOURCE_LINES) in response.json()["detail"]

    def test_ast_depth_limit_returns_413(self):
        code = "x = a" + (".b" * (MAX_AST_DEPTH + 5))
        response = client.post("/api/analyze", json={"code": code})
        assert response.status_code == 413
        assert "depth" in response.json()["detail"].lower()

    def test_ast_node_limit_returns_413(self):
        code = "x = [" + ", ".join(["0"] * MAX_AST_NODES) + "]"
        response = client.post("/api/analyze", json={"code": code})
        assert response.status_code == 413
        assert "node" in response.json()["detail"].lower()

    def test_request_body_limit_returns_413(self):
        response = client.post(
            "/api/analyze",
            content=b"{" + (b"a" * (MAX_REQUEST_BYTES + 1)) + b"}",
            headers={"Content-Type": "application/json"},
        )
        assert response.status_code == 413
        assert "too large" in response.json()["detail"].lower()

    def test_analyzed_source_is_never_executed(self, tmp_path: Path):
        marker = tmp_path / "executed.txt"
        code = (
            "result = []\n"
            f"for x in [__import__('pathlib').Path({str(marker)!r}).write_text('executed')]:\n"
            "    result.append(x)\n"
        )

        response = client.post("/api/analyze", json={"code": code})

        assert response.status_code == 200
        assert response.json()["applied"]
        assert not marker.exists()

    def test_internal_errors_do_not_leak_details(self, monkeypatch: pytest.MonkeyPatch):
        class ExplodingAnalyzer:
            def __init__(self, _source: str) -> None:
                raise RuntimeError("secret internal detail")

        monkeypatch.setattr(api_app, "CodeAnalyzer", ExplodingAnalyzer)
        with TestClient(app, raise_server_exceptions=False) as unsafe_client:
            response = unsafe_client.post("/api/analyze", json={"code": SAFE_CODE})

        assert response.status_code == 500
        body = response.json()
        assert body["detail"] == "Internal analysis error. No result was applied."
        assert "secret" not in response.text
        assert "Traceback" not in response.text


class TestCORS:
    def test_simple_request_allows_configured_origin(self):
        origin = "http://localhost:5173"
        response = client.get("/api/health", headers={"Origin": origin})
        assert response.headers.get("access-control-allow-origin") == origin

    def test_unknown_origin_gets_no_cors_permission(self):
        response = client.get(
            "/api/health", headers={"Origin": "https://evil.example"}
        )
        assert response.headers.get("access-control-allow-origin") is None

    def test_preflight_allows_post(self):
        response = client.options(
            "/api/analyze",
            headers={
                "Origin": "http://localhost:5173",
                "Access-Control-Request-Method": "POST",
                "Access-Control-Request-Headers": "content-type",
            },
        )
        assert response.status_code == 200
        assert "POST" in response.headers.get("access-control-allow-methods", "")
        assert "content-type" in response.headers.get(
            "access-control-allow-headers", ""
        ).lower()

    def test_environment_can_define_explicit_origins(
        self, monkeypatch: pytest.MonkeyPatch
    ):
        monkeypatch.setenv("KIMIKO_CORS_ORIGINS", "https://app.example/")
        env_app = create_app()
        env_client = TestClient(env_app)

        allowed = env_client.get(
            "/api/health", headers={"Origin": "https://app.example"}
        )
        denied = env_client.get(
            "/api/health", headers={"Origin": "http://localhost:5173"}
        )
        assert allowed.headers.get("access-control-allow-origin") == "https://app.example"
        assert denied.headers.get("access-control-allow-origin") is None

    def test_wildcard_cors_origin_is_rejected(self, monkeypatch: pytest.MonkeyPatch):
        monkeypatch.setenv("KIMIKO_CORS_ORIGINS", "*")
        with pytest.raises(RuntimeError, match="explicit origins"):
            create_app()
