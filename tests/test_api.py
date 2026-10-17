"""Tests for the Kimiko Web Playground API (``api/app.py``)."""

from __future__ import annotations

from fastapi.testclient import TestClient

from api.app import DEFAULT_ENABLED_RULES, AnalyzeRequest, app

client = TestClient(app)


SAFE_CODE = "result = []\nfor x in items:\n    result.append(x * 2)\n"

MIXED_CODE = (
    "result = []\n"
    "for x in items:\n"
    "    result.append(x * 2)\n"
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

    def test_default_enabled_rules(self):
        request = AnalyzeRequest(code="x = 1")
        assert request.enabled_rules == DEFAULT_ENABLED_RULES
        assert "LOOP_TO_COMP" in request.enabled_rules
        assert "IDENTITY_COMPARE" in request.enabled_rules

    def test_enabled_rules_override(self):
        request = AnalyzeRequest(code="x = 1", enabled_rules=["DICT_GET"])
        assert request.enabled_rules == ["DICT_GET"]


class TestHealthEndpoint:
    def test_health(self):
        response = client.get("/api/health")
        assert response.status_code == 200
        body = response.json()
        assert body["status"] == "ok"
        assert "version" in body


class TestAnalyzeEndpoint:
    def test_response_shape(self):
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
        code = "if key in d:\n    val = d[key]\nelse:\n    val = 0\n"
        body = client.post("/api/analyze", json={"code": code}).json()
        assert "val = d.get(key, 0)" in body["transformed_code"]
        assert body["applied"][0]["rule"] == "DICT_GET"

    def test_enabled_rules_filters_candidates(self):
        code = (
            "result = []\n"
            "for x in items:\n"
            "    result.append(x * 2)\n"
            "if z in [1, 2, 3]:\n"
            "    pass\n"
        )
        body = client.post(
            "/api/analyze",
            json={"code": code, "enabled_rules": ["LIST_TO_SET_IN"]},
        ).json()

        assert [entry["rule"] for entry in body["applied"]] == ["LIST_TO_SET_IN"]
        # The disabled loop rule must not be applied.
        assert "for x in items:" in body["transformed_code"]
        assert "z in {1, 2, 3}" in body["transformed_code"]

    def test_empty_enabled_rules_applies_nothing(self):
        body = client.post(
            "/api/analyze", json={"code": SAFE_CODE, "enabled_rules": []}
        ).json()
        assert body["applied"] == []
        assert body["transformed_code"] == SAFE_CODE
        assert body["diff"] == ""

    def test_lowercase_rule_values_accepted(self):
        body = client.post(
            "/api/analyze",
            json={"code": SAFE_CODE, "enabled_rules": ["loop_to_comprehension"]},
        ).json()
        assert [entry["rule"] for entry in body["applied"]] == ["LOOP_TO_COMP"]

    def test_unknown_rules_are_ignored(self):
        body = client.post(
            "/api/analyze",
            json={"code": SAFE_CODE, "enabled_rules": ["NOT_A_RULE"]},
        ).json()
        assert body["applied"] == []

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
        assert len(body["blocked"]) == 1
        blocked = body["blocked"][0]
        assert blocked["rule"] == "LOOP_TO_COMP"
        assert blocked["line"] == 1
        assert blocked["hazard"] == "SCOPE_LEAK"
        assert "x" in blocked["description"]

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

    def test_syntax_error_returns_400(self):
        response = client.post("/api/analyze", json={"code": "def broken(:\n    pass"})
        assert response.status_code == 400
        assert "syntax" in response.json()["detail"].lower()

    def test_missing_code_returns_422(self):
        response = client.post("/api/analyze", json={})
        assert response.status_code == 422


class TestCORS:
    def test_simple_request_allows_origin(self):
        origin = "http://localhost:5173"
        response = client.get("/api/health", headers={"Origin": origin})
        allowed = response.headers.get("access-control-allow-origin")
        assert allowed in {"*", origin}

    def test_preflight_allows_post(self):
        response = client.options(
            "/api/analyze",
            headers={
                "Origin": "http://localhost:5173",
                "Access-Control-Request-Method": "POST",
            },
        )
        assert response.status_code == 200
        assert "POST" in response.headers.get("access-control-allow-methods", "")
