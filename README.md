# PAM Sentinel

A **Privileged Access Management (PAM) Sentinel** prototype for insider threat detection using machine learning and a real-time executive dashboard.

---

## Project Structure

```
├── anomaly_detector.py   # ML Anomaly Detection Engine (scikit-learn IsolationForest)
├── main.py               # FastAPI Backend — 4 REST endpoints
├── test_backend.py       # Automated pytest verification suite (8/8 passed)
└── index.html            # Dark-themed Executive Risk Dashboard (SPA)
```

---

## Features

- **ML-Powered Risk Scoring** — IsolationForest trained on synthetic normal session profiles. Scores each session 0–100 (`>75` = SUSPICIOUS).
- **FastAPI REST API** — In-memory session state, 4 endpoints: `/api/status`, `/api/sessions`, `/api/freeze`, `/api/approve`
- **Live Dashboard** — Polls backend every 3 seconds. Animated health gauge, elevated risk table, emergency freeze slider.
- **Approval Workflows** — High-friction UX (mandatory justification + swipe-to-authorize) to prevent accidental privilege escalation.

---

## Tech Stack

| Layer | Technology |
|---|---|
| ML Engine | Python, scikit-learn (IsolationForest), NumPy |
| Backend | FastAPI, Uvicorn, Pydantic |
| Testing | pytest, httpx, FastAPI TestClient |
| Frontend | HTML, Tailwind CSS CDN, Vanilla JavaScript |

---

## How to Run

### 1. Install Dependencies
```bash
pip install fastapi uvicorn scikit-learn numpy pytest httpx
```

### 2. Start the Backend Server
```bash
uvicorn main:app --reload --port 8000
```

### 3. Open the Dashboard
Open `index.html` in your browser.

### 4. Run Tests
```bash
pytest test_backend.py -v
```

---

## API Endpoints

| Endpoint | Method | Description |
|---|---|---|
| `/api/status` | `GET` | System health score, active sessions, pending approvals |
| `/api/sessions` | `GET` | All 36 session records with anomaly scores |
| `/api/freeze` | `POST` | Freeze/isolate a session `{ "session_id": "..." }` |
| `/api/approve` | `POST` | Approve a workflow `{ "workflow_id": "...", "reason": "..." }` |
| `/docs` | `GET` | Auto-generated Swagger UI |

---

## Test Results

```
============================= test session starts =============================
collected 8 items

test_backend.py ........                                         [100%]

======================== 8 passed in 3.69s =============================
```
