# AegisGuard Security Observability & Compliance Platform

A cloud-ready DevSecOps Security Observability & Compliance Platform featuring interactive workflow visualizers, real-time WebSocket telemetry streaming, an emergency stop kill-switch, and a multi-tenant PostgreSQL/SQLite data store.

## Features
- **Frontend Dashboard**: Dark-mode dashboard built with Tailwind CSS, Lucide icons, and interactive workflow node cards (`Pending`, `In-Progress`, `Passed`, `Failed`, `Aborted`).
- **Asynchronous Engine**: Multi-step compliance assessment workflow engine (`Inspection` $\rightarrow$ `Configuration Check` $\rightarrow$ `Vulnerability Scan` $\rightarrow$ `Report`).
- **Real-Time Telemetry**: Real-time audit log streaming using WebSockets.
- **Emergency Stop (Kill-Switch)**: Emergency abort endpoint (`POST /api/scans/{scan_id}/abort`) to halt task execution safely.
- **Multi-Tenant Schema**: Isolated tenant database architecture (`db/schema.sql`).

## Quickstart

### Prerequisites
- Python 3.10+
- PostgreSQL / SQLite

### Installation & Run

1. **Install Dependencies**:
   ```bash
   python -m pip install fastapi uvicorn pydantic celery redis sqlalchemy websockets
   ```

2. **Start the Platform Server**:
   ```bash
   python -m uvicorn backend.main:app --host 0.0.0.0 --port 3000
   ```

3. **Access Dashboard**:
   Open [http://localhost:3000](http://localhost:3000) in your browser.
