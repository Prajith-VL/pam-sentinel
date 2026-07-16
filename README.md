# PAM Sentinel 🛡️
### AI-Driven Privileged Access Management & Real-Time Insider Threat Detection

PAM Sentinel is a proactive, zero-trust security infrastructure prototype engineered to intercept privileged access misuse and insider threats in real time. By shifting away from passive, static credential vaults, it establishes a live **behavioral analysis loop** coupled with an **executive dashboard grounded in cognitive psychology** to isolate malicious, negligent, or compromised administrative sessions before data exfiltration occurs.

---

## 🚀 Core Features & Architectural Pillars

### 1. Machine Learning Anomaly Detection Core
* **Algorithm:** Driven by a calibrated `IsolationForest` engine (Scikit-Learn).
* **Telemetry Matrix:** Evaluates real-time behavioral vectors across three primary streams:
  * **Session Duration:** Continuous execution window (Minutes).
  * **Command Density:** Transaction frequency (Administrative operations executed per minute).
  * **Core Hours Mismatch:** Binary indicator evaluating out-of-bounds structural time windows.
* **Continuous Score Calibration:** Implements a piecewise linear interpolation matrix mapping raw mathematical decision boundaries to a highly readable `0-100` Anomaly Score. Any session exceeding a threshold of **75** is automatically re-classified as `SUSPICIOUS`.

### 2. Zero-Vault Architectural Pipeline (FastAPI Backend)
* Eliminates the single point of failure standard in static administrative databases.
* Engineered with a thread-safe, reactive in-memory data state store cache.
* Fully configured with Cross-Origin Resource Sharing (CORS) security handlers to guarantee seamless browser execution loops.

### 3. Cognitive Psychology-Informed Interface (Tailwind CSS Canvas)
* **Alert Fatigue Mitigation (Miller's Law):** Layout is deliberately chunked into exactly 5 distinct visual telemetry clusters to maintain high cognitive processing speeds under stress.
* **Friction Barriers:** Implements structural human-in-the-loop validation hurdles (such as mandatory justification inputs and custom interactive authorization sliders) to interrupt mindless, automated click-scripts and prevent accidental, complacent security overrides.

---

## 📊 System Architecture & Data Flow

```text
┌──────────────────────────────────────────────────────────────┐
│                    CLIENT LAYER (Browser)                     │
│                     index.html  (SPA)                         │
│   ┌───────────────┐  ┌────────────────┐  ┌────────────────┐  │
│   │ Health Gauge  │  │ Sessions Table │  │ Freeze Slider  │  │
│   │  /api/status  │  │ /api/sessions  │  │  /api/freeze   │  │
│   └──────┬────────┘  └───────┬────────┘  └────────┬───────┘  │
│          │ fetch()           │ fetch()             │ fetch()   │
└──────────┼───────────────────┼─────────────────────┼──────────┘
           │  HTTP (Port 8000) │                     │
           ▼                   ▼                     ▼
┌──────────────────────────────────────────────────────────────┐
│                  BACKEND LAYER (FastAPI / Uvicorn)            │
│                          main.py                             │
│                                                              │
│  GET /api/status   ──> Multi-counter cluster engine          │
│  GET /api/sessions ──> Returns active seeded database array  │
│  POST /api/freeze  ──> Mutates state target -> FROZEN        │
│  POST /api/approve ──> Registers override validation reason  │
│                                                              │
│  ┌──────────────────────────────────────────────────────┐    │
│  │              In-Memory Thread-Safe Cache             │    │
│  │  sessions_db = [{ session telemetry elements }]     │    │
│  └──────────────────────────────────────────────────────┘    │
│             │ score_session()                                 │
└─────────────┼────────────────────────────────────────────────┘
              ▼
┌──────────────────────────────────────────────────────────────┐
│              ML LAYER (anomaly_detector.py)                  │
│                                                              │
│  IsolationForest Engine (Unsupervised Outlier Detection)      │
│  Piecewise Linear Interpolation Range: 0 - 100               │
└──────────────────────────────────────────────────────────────┘
