"""Tests for evaluation metrics and dashboard API."""

from fastapi.testclient import TestClient
from demo import run_demo
from src.dashboard.app import STATE, app


def test_demo_and_dashboard_api():
    report = run_demo()
    assert "rules_only" in report
    assert "hybrid" in report
    assert report["hybrid"]["recall"] >= report["rules_only"]["recall"]

    STATE["metrics"] = report
    client = TestClient(app)
    res = client.get("/api/metrics")
    assert res.status_code == 200
    assert "hybrid" in res.json()
