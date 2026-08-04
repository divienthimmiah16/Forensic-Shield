import asyncio
import json
import uuid
import os
from typing import Dict, List, Set
from fastapi import FastAPI, WebSocket, WebSocketDisconnect, Depends, HTTPException, BackgroundTasks
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse
from pydantic import BaseModel
from sqlalchemy.orm import Session

from backend.database import engine, get_db, Base
from backend.models import Tenant, Scan, AssetNode, AuditLog
from engine.compliance_checker import ComplianceCheckerEngine, set_abort_flag, is_aborted

# Create tables
Base.metadata.create_all(bind=engine)

os.makedirs("frontend", exist_ok=True)

app = FastAPI(title="AegisGuard Security Observability API", version="1.0.0")

# CORS middleware
app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

@app.get("/")
def read_root():
    return FileResponse("frontend/index.html")

# Global event loop reference for broadcasting from threads
MAIN_LOOP = None

@app.on_event("startup")
async def startup_event():
    global MAIN_LOOP
    MAIN_LOOP = asyncio.get_running_loop()

# Active WebSocket connections per scan_id
class ConnectionManager:
    def __init__(self):
        self.active_connections: Dict[str, Set[WebSocket]] = {}

    async def connect(self, scan_id: str, websocket: WebSocket):
        await websocket.accept()
        if scan_id not in self.active_connections:
            self.active_connections[scan_id] = set()
        self.active_connections[scan_id].add(websocket)

    def disconnect(self, scan_id: str, websocket: WebSocket):
        if scan_id in self.active_connections:
            self.active_connections[scan_id].discard(websocket)
            if not self.active_connections[scan_id]:
                del self.active_connections[scan_id]

    async def broadcast(self, scan_id: str, data: dict):
        if scan_id in self.active_connections:
            for connection in list(self.active_connections[scan_id]):
                try:
                    await connection.send_json(data)
                except Exception:
                    pass

manager = ConnectionManager()

def safe_broadcast(scan_id: str, data: dict):
    if MAIN_LOOP and MAIN_LOOP.is_running():
        asyncio.run_coroutine_threadsafe(manager.broadcast(scan_id, data), MAIN_LOOP)

# Request schemas
class ScanLaunchRequest(BaseModel):
    target_scope: str
    tenant_id: str = "default_tenant"

# Helper for updating DB & WS
def update_node_in_db(scan_id: str, node_id: str, status: str, details: str):
    db: Session = next(get_db())
    try:
        node = db.query(AssetNode).filter(AssetNode.id == node_id).first()
        if not node:
            parts = node_id.split("_node_")
            node_idx = parts[1] if len(parts) > 1 else "1"
            type_map = {
                "1": ("Inspection", "Scope & API Spec Parsing", None),
                "2": ("Configuration Check", "TLS & Auth Policy Audit", f"{scan_id}_node_1"),
                "3": ("Vulnerability Scan", "OWASP Top 10 & API Endpoint Scan", f"{scan_id}_node_2"),
                "4": ("Report", "Compliance Verification & Report Generation", f"{scan_id}_node_3"),
            }
            n_type, n_label, parent_id = type_map.get(node_idx, ("Inspection", f"Node {node_idx}", None))
            node = AssetNode(
                id=node_id,
                scan_id=scan_id,
                node_type=n_type,
                label=n_label,
                status=status,
                parent_id=parent_id,
                details=details
            )
            db.add(node)
        else:
            node.status = status
            node.details = details
        db.commit()

        event_data = {
            "type": "NODE_UPDATE",
            "node": {
                "id": node.id,
                "label": node.label,
                "node_type": node.node_type,
                "status": node.status,
                "parent_id": node.parent_id,
                "details": node.details
            }
        }
        safe_broadcast(scan_id, event_data)
    except Exception as e:
        print("Error updating node in DB:", e)
    finally:
        db.close()

def log_to_db(scan_id: str, message: str, level: str = "INFO"):
    db: Session = next(get_db())
    try:
        log_entry = AuditLog(scan_id=scan_id, message=message, log_level=level)
        db.add(log_entry)
        db.commit()

        event_data = {
            "type": "LOG_ENTRY",
            "log": {
                "level": level,
                "message": message,
                "timestamp": str(log_entry.timestamp or "")
            }
        }
        safe_broadcast(scan_id, event_data)
    except Exception as e:
        print("Error logging to DB:", e)
    finally:
        db.close()

def run_scan_worker(scan_id: str, target_scope: str):
    engine_instance = ComplianceCheckerEngine(
        scan_id=scan_id,
        target_scope=target_scope,
        update_node_callback=update_node_in_db,
        log_callback=log_to_db
    )
    final_status = engine_instance.run_assessment()
    
    db: Session = next(get_db())
    scan = db.query(Scan).filter(Scan.id == scan_id).first()
    if scan:
        scan.status = final_status
        db.commit()
    db.close()

    safe_broadcast(scan_id, {"type": "SCAN_STATUS", "status": final_status})

# REST Endpoints
@app.post("/api/scans/launch")
async def launch_scan(req: ScanLaunchRequest, background_tasks: BackgroundTasks, db: Session = Depends(get_db)):
    tenant = db.query(Tenant).filter(Tenant.id == req.tenant_id).first()
    if not tenant:
        tenant = Tenant(id=req.tenant_id, name="Default Organization")
        db.add(tenant)
        db.commit()

    scan_id = f"scan_{uuid.uuid4().hex[:8]}"
    new_scan = Scan(id=scan_id, tenant_id=req.tenant_id, target_scope=req.target_scope, status="In-Progress")
    db.add(new_scan)
    db.commit()

    log_to_db(scan_id, f"Scan initiated for target: {req.target_scope}")

    background_tasks.add_task(run_scan_worker, scan_id, req.target_scope)

    return {"scan_id": scan_id, "status": "In-Progress", "target_scope": req.target_scope}

@app.post("/api/scans/{scan_id}/abort")
async def abort_scan(scan_id: str, db: Session = Depends(get_db)):
    scan = db.query(Scan).filter(Scan.id == scan_id).first()
    if not scan:
        raise HTTPException(status_code=404, detail="Scan not found")

    set_abort_flag(scan_id)
    scan.status = "Aborted"
    db.commit()

    log_to_db(scan_id, "Emergency stop signal sent! Halting scan worker...", level="WARNING")
    safe_broadcast(scan_id, {"type": "SCAN_STATUS", "status": "Aborted"})

    return {"scan_id": scan_id, "status": "Aborted", "message": "Emergency stop initiated."}

@app.get("/api/scans/{scan_id}/tree")
async def get_scan_tree(scan_id: str, db: Session = Depends(get_db)):
    scan = db.query(Scan).filter(Scan.id == scan_id).first()
    if not scan:
        raise HTTPException(status_code=404, detail="Scan not found")

    nodes = db.query(AssetNode).filter(AssetNode.scan_id == scan_id).all()
    logs = db.query(AuditLog).filter(AuditLog.scan_id == scan_id).all()

    return {
        "scan_id": scan.id,
        "status": scan.status,
        "target_scope": scan.target_scope,
        "nodes": [
            {
                "id": n.id,
                "label": n.label,
                "node_type": n.node_type,
                "status": n.status,
                "parent_id": n.parent_id,
                "details": n.details
            } for n in nodes
        ],
        "logs": [
            {
                "level": l.log_level,
                "message": l.message,
                "timestamp": str(l.timestamp or "")
            } for l in logs
        ]
    }

@app.websocket("/ws/scans/{scan_id}")
async def websocket_endpoint(websocket: WebSocket, scan_id: str):
    await manager.connect(scan_id, websocket)
    try:
        while True:
            await websocket.receive_text()
    except WebSocketDisconnect:
        manager.disconnect(scan_id, websocket)
