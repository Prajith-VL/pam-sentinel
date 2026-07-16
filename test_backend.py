import pytest
from fastapi.testclient import TestClient
from anomaly_detector import PAMAnomalyDetector
from main import app, sessions_db

# Instantiate TestClient for FastAPI endpoints
client = TestClient(app)

# ----------------------------------------------------
# 1. Anomaly Detector Unit Tests
# ----------------------------------------------------

def test_detector_normal_behavior():
    """
    Verify that normal, low-risk user behavior yields a low anomaly score (<= 50)
    and classifies the session as safe (not suspicious).
    """
    detector = PAMAnomalyDetector()
    
    # 15 minutes, 1.5 commands per min, regular hours
    score = detector.score_session(duration_mins=15.0, command_density=1.5, off_hours=0)
    assert score < 50.0
    assert not detector.is_suspicious(duration_mins=15.0, command_density=1.5, off_hours=0)

def test_detector_anomalous_behavior():
    """
    Verify that highly anomalous user behavior yields a high anomaly score (> 75)
    and classifies the session as suspicious.
    """
    detector = PAMAnomalyDetector()
    
    # 150 minutes, 25 commands per min, off-hours mismatch
    score = detector.score_session(duration_mins=150.0, command_density=25.0, off_hours=1)
    assert score > 75.0
    assert detector.is_suspicious(duration_mins=150.0, command_density=25.0, off_hours=1)


# ----------------------------------------------------
# 2. FastAPI Endpoints Integration Tests
# ----------------------------------------------------

def test_api_status():
    """
    Verify GET /api/status returns the correct infrastructure counts and system health score.
    At start: Active = 32, Pending Approvals = 4.
    """
    response = client.get("/api/status")
    assert response.status_code == 200
    
    data = response.json()
    assert "active_sessions" in data
    assert "pending_approvals" in data
    assert "system_health_score" in data
    
    assert data["active_sessions"] == 32
    assert data["pending_approvals"] == 4
    assert 0.0 <= data["system_health_score"] <= 100.0

def test_api_sessions():
    """
    Verify GET /api/sessions returns all seeded session records.
    Check structural fields.
    """
    response = client.get("/api/sessions")
    assert response.status_code == 200
    
    sessions = response.json()
    assert isinstance(sessions, list)
    assert len(sessions) == 36  # 32 active + 4 pending
    
    first_session = sessions[0]
    required_keys = {
        "session_id", "user_identity", "targeted_resource", 
        "duration", "command_density", "core_hours_mismatch", 
        "status", "anomaly_score", "classification", "workflow_id", "reason"
    }
    assert required_keys.issubset(first_session.keys())

def test_api_freeze_session():
    """
    Verify POST /api/freeze updates the status of an active session to 'FROZEN'.
    Also verify status counters are updated dynamically.
    """
    # Verify initial status of target active session
    target_id = "sess_002"
    session_ref = next((s for s in sessions_db if s["session_id"] == target_id), None)
    assert session_ref is not None
    assert session_ref["status"] == "ACTIVE"
    
    # Freeze session
    response = client.post("/api/freeze", json={"session_id": target_id})
    assert response.status_code == 200
    assert response.json()["status"] == "success"
    
    # Assert status updated to FROZEN
    assert session_ref["status"] == "FROZEN"
    
    # Assert GET /api/status active count decreases by 1 (from 32 to 31)
    status_response = client.get("/api/status")
    assert status_response.json()["active_sessions"] == 31

def test_api_freeze_not_found():
    """
    Verify POST /api/freeze returns 404 for an invalid session ID.
    """
    response = client.post("/api/freeze", json={"session_id": "non_existent_id"})
    assert response.status_code == 404

def test_api_approve_session():
    """
    Verify POST /api/approve updates status of a pending session to 'APPROVED'
    and logs the approval reason. Also verify pending count updates.
    """
    target_wf = "wf_001"
    session_ref = next((s for s in sessions_db if s["workflow_id"] == target_wf), None)
    assert session_ref is not None
    assert session_ref["status"] == "PENDING_APPROVAL"
    assert session_ref["reason"] is None
    
    # Approve session
    approval_reason = "Verified admin request via phone confirmation"
    response = client.post("/api/approve", json={"workflow_id": target_wf, "reason": approval_reason})
    assert response.status_code == 200
    assert response.json()["status"] == "success"
    
    # Assert status updated to APPROVED and reason logged
    assert session_ref["status"] == "APPROVED"
    assert session_ref["reason"] == approval_reason
    
    # Assert GET /api/status pending count decreases by 1 (from 4 to 3)
    status_response = client.get("/api/status")
    assert status_response.json()["pending_approvals"] == 3

def test_api_approve_not_found():
    """
    Verify POST /api/approve returns 404 for an invalid workflow ID.
    """
    response = client.post("/api/approve", json={"workflow_id": "non_existent_wf", "reason": "No reason"})
    assert response.status_code == 404
