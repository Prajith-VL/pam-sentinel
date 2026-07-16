import random
from fastapi import FastAPI, HTTPException, status
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel
from typing import List, Optional
from anomaly_detector import PAMAnomalyDetector

# 1. Initialize FastAPI app and enable CORS
app = FastAPI(title="PAM Sentinel Prototype API")

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

# 2. Instantiate the anomaly detector
detector = PAMAnomalyDetector()

# 3. Define models for requests
class FreezeRequest(BaseModel):
    session_id: str

class ApproveRequest(BaseModel):
    workflow_id: str
    reason: str

class SessionRecord(BaseModel):
    session_id: str
    user_identity: str
    targeted_resource: str
    duration: float
    command_density: float
    core_hours_mismatch: int
    status: str  # 'ACTIVE', 'PENDING_APPROVAL', 'APPROVED', 'FROZEN'
    anomaly_score: float
    classification: str  # 'SAFE', 'SUSPICIOUS'
    workflow_id: Optional[str] = None
    reason: Optional[str] = None

# In-memory session store
sessions_db: List[dict] = []

def add_session(
    session_id: str,
    user_identity: str,
    targeted_resource: str,
    duration: float,
    command_density: float,
    core_hours_mismatch: int,
    status_str: str,
    workflow_id: Optional[str] = None
):
    score = detector.score_session(duration, command_density, core_hours_mismatch)
    classification = "SUSPICIOUS" if score > 75.0 else "SAFE"
    
    session = {
        "session_id": session_id,
        "user_identity": user_identity,
        "targeted_resource": targeted_resource,
        "duration": duration,
        "command_density": command_density,
        "core_hours_mismatch": core_hours_mismatch,
        "status": status_str,
        "anomaly_score": score,
        "classification": classification,
        "workflow_id": workflow_id,
        "reason": None
    }
    sessions_db.append(session)

# Seed initial data to match specification counts:
# Spec requires: Active Sessions (32) and Pending Approvals (4)
# Let's seed detailed specific sessions first:
add_session(
    session_id="sess_001",
    user_identity="j.doe_adm",
    targeted_resource="production-db-replica",
    duration=120.0,
    command_density=15.5,
    core_hours_mismatch=1,
    status_str="ACTIVE"
)

add_session(
    session_id="sess_002",
    user_identity="svc_jenkins",
    targeted_resource="ci-cd-pipeline-runner",
    duration=10.0,
    command_density=1.2,
    core_hours_mismatch=0,
    status_str="ACTIVE"
)

add_session(
    session_id="sess_003",
    user_identity="a.kapoor",
    targeted_resource="k8s-admin-namespace",
    duration=45.0,
    command_density=2.5,
    core_hours_mismatch=0,
    status_str="PENDING_APPROVAL",
    workflow_id="wf_001"
)

# Seed remaining sessions to match exactly 32 Active and 4 Pending Approvals
# Generate 30 more active sessions
random.seed(1337)  # Set seed for reproducible anomaly scores
users_pool = ["sys_backup", "d.miller", "m.rossi", "t.smith", "sec_scanner", "deploy_bot"]
resources_pool = ["app-server-01", "payment-gateway", "logs-collector", "auth-service", "k8s-node-2"]

# We already have 2 active sessions (j.doe_adm, svc_jenkins), need 30 more to hit 32
for i in range(4, 34):
    user = random.choice(users_pool)
    resource = random.choice(resources_pool)
    # Most generated sessions should be normal, with occasional random outliers
    is_outlier = random.random() < 0.1
    if is_outlier:
        duration = round(random.uniform(90.0, 180.0), 1)
        density = round(random.uniform(10.0, 20.0), 1)
        off_hours = 1
    else:
        duration = round(random.uniform(5.0, 50.0), 1)
        density = round(random.uniform(0.5, 4.0), 1)
        off_hours = 0
        
    add_session(
        session_id=f"sess_{i:03d}",
        user_identity=user,
        targeted_resource=resource,
        duration=duration,
        command_density=density,
        core_hours_mismatch=off_hours,
        status_str="ACTIVE"
    )

# We already have 1 pending approval (a.kapoor), need 3 more to hit 4
for i in range(1, 4):
    user = random.choice(users_pool)
    resource = random.choice(resources_pool)
    duration = round(random.uniform(10.0, 40.0), 1)
    density = round(random.uniform(0.5, 3.0), 1)
    
    add_session(
        session_id=f"sess_pending_{i}",
        user_identity=user,
        targeted_resource=resource,
        duration=duration,
        command_density=density,
        core_hours_mismatch=0,
        status_str="PENDING_APPROVAL",
        workflow_id=f"wf_00{i+1}"
    )

# 4. Implement core endpoints
@app.get("/api/status")
def get_status():
    """
    Returns general infrastructure counts:
    - Active Sessions
    - Pending Approvals
    - System Health Score (dynamically calculated from active sessions anomaly scores)
    """
    active_sessions = [s for s in sessions_db if s["status"] == "ACTIVE"]
    pending_approvals = [s for s in sessions_db if s["status"] == "PENDING_APPROVAL"]
    
    # Calculate System Health Score: 100 - average anomaly score of active sessions.
    # High anomaly scores lower the system health.
    if active_sessions:
        avg_anomaly = sum(s["anomaly_score"] for s in active_sessions) / len(active_sessions)
        system_health = max(0.0, min(100.0, 100.0 - avg_anomaly))
    else:
        system_health = 100.0
        
    return {
        "active_sessions": len(active_sessions),
        "pending_approvals": len(pending_approvals),
        "system_health_score": round(system_health, 1)
    }

@app.get("/api/sessions", response_model=List[SessionRecord])
def get_sessions():
    """
    Returns an array of all session records.
    """
    return sessions_db

@app.post("/api/freeze")
def freeze_session(payload: FreezeRequest):
    """
    Isolates an active session by updating its status to 'FROZEN'.
    """
    for session in sessions_db:
        if session["session_id"] == payload.session_id:
            session["status"] = "FROZEN"
            return {"status": "success", "message": f"Session {payload.session_id} has been isolated/frozen."}
            
    raise HTTPException(
        status_code=status.HTTP_404_NOT_FOUND,
        detail=f"Session with ID {payload.session_id} not found."
    )

@app.post("/api/approve")
def approve_session(payload: ApproveRequest):
    """
    Modifies authorization state of a pending session.
    Sets status to 'APPROVED' and records approval reason.
    """
    for session in sessions_db:
        if session["workflow_id"] == payload.workflow_id:
            if session["status"] != "PENDING_APPROVAL":
                raise HTTPException(
                    status_code=status.HTTP_400_BAD_REQUEST,
                    detail=f"Workflow {payload.workflow_id} is not in PENDING_APPROVAL state (current: {session['status']})."
                )
            session["status"] = "APPROVED"
            session["reason"] = payload.reason
            return {"status": "success", "message": f"Workflow {payload.workflow_id} approved."}
            
    raise HTTPException(
        status_code=status.HTTP_404_NOT_FOUND,
        detail=f"Workflow with ID {payload.workflow_id} not found."
    )
