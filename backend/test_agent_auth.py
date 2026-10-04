import pytest
from fastapi import HTTPException
from fastapi.testclient import TestClient
import main
import auth

def test_agent_ingest_auth_success(monkeypatch):
    monkeypatch.setattr(auth, "AGENT_API_KEY", "super_secret_key")
    client = TestClient(main.app)
    # The payload doesn't matter much as long as auth passes, but let's provide a valid batch
    payload = [{
        "source_ip": "1.2.3.4",
        "event_type": "login_attempt",
        "severity": "medium",
        "raw_message": "test",
        "tenant_id": "default"
    }]
    # We mock log_queue.enqueue to not depend on redis for this test
    monkeypatch.setattr(main, "queue_logs", lambda logs: None)
    
    resp = client.post("/agents/ingest/batch", json=payload, headers={"X-API-Key": "super_secret_key"})
    assert resp.status_code == 200

def test_agent_ingest_auth_failure(monkeypatch):
    monkeypatch.setattr(auth, "AGENT_API_KEY", "super_secret_key")
    client = TestClient(main.app)
    payload = [{
        "source_ip": "1.2.3.4",
        "event_type": "login_attempt",
        "severity": "medium",
        "raw_message": "test",
        "tenant_id": "default"
    }]
    monkeypatch.setattr(main, "queue_logs", lambda logs: None)
    
    resp = client.post("/agents/ingest/batch", json=payload, headers={"X-API-Key": "wrong_key"})
    assert resp.status_code == 401

def test_agent_ingest_auth_missing_key(monkeypatch):
    monkeypatch.setattr(auth, "AGENT_API_KEY", "super_secret_key")
    client = TestClient(main.app)
    payload = [{
        "source_ip": "1.2.3.4",
        "event_type": "login_attempt",
        "severity": "medium",
        "raw_message": "test",
        "tenant_id": "default"
    }]
    monkeypatch.setattr(main, "queue_logs", lambda logs: None)
    
    resp = client.post("/agents/ingest/batch", json=payload)
    assert resp.status_code == 401

def test_agent_ingest_server_unconfigured(monkeypatch):
    monkeypatch.setattr(auth, "AGENT_API_KEY", None)
    client = TestClient(main.app)
    payload = [{
        "source_ip": "1.2.3.4",
        "event_type": "login_attempt",
        "severity": "medium",
        "raw_message": "test",
        "tenant_id": "default"
    }]
    monkeypatch.setattr(main, "queue_logs", lambda logs: None)
    
    resp = client.post("/agents/ingest/batch", json=payload, headers={"X-API-Key": "any"})
    assert resp.status_code == 500
