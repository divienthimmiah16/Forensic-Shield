import os
import json
import uuid
import datetime
from typing import Dict, List, Optional
from fastapi import FastAPI, Depends, HTTPException, UploadFile, File, Form, Query, Response
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse, StreamingResponse
from pydantic import BaseModel
from sqlalchemy.orm import Session
from sqlalchemy import desc

from backend.database import get_db, init_db_seeds, hash_password
from backend.models import User, AnalysisReport, ThreatIntelHash, SystemLog, Notification
from engine.forensics_engine import AntiForensicsEngine
from engine.leak_validator import DarkWebLeakValidator
from engine.ai_copilot import AICopilotEngine

# Initialize DB tables & seed data
init_db_seeds()

os.makedirs("uploads", exist_ok=True)

app = FastAPI(
    title="Automated Anti-Forensics Analysis & Dark Web File Leak Validator",
    version="2.0.0",
    description="Enterprise Cybersecurity Observability & Forensic Audit Platform"
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

# Root endpoint serving UI
@app.get("/")
def read_root():
    return FileResponse("frontend/index.html")

# Schemas
class LoginRequest(BaseModel):
    username: str
    password: str

class RegisterRequest(BaseModel):
    username: str
    email: str
    password: str
    full_name: Optional[str] = None
    role: Optional[str] = "Analyst"

class HashLookupRequest(BaseModel):
    hash_value: str

class IntelHashCreateRequest(BaseModel):
    hash_value: str
    source_name: str
    category: str
    date_detected: str
    confidence_score: float = 95.0
    impact_assessment: str = "High"
    description: Optional[str] = ""

class RoleUpdateRequest(BaseModel):
    role: str

class PasswordResetRequest(BaseModel):
    email: str
    new_password: str

# Authentication Endpoints
@app.post("/api/auth/login")
def login(req: LoginRequest, db: Session = Depends(get_db)):
    pwd_h = hash_password(req.password)
    user = db.query(User).filter(User.username == req.username, User.password_hash == pwd_h).first()
    if not user:
        raise HTTPException(status_code=401, detail="Invalid username or password")
    
    # Audit log
    sys_log = SystemLog(user_id=user.id, log_level="INFO", action="USER_LOGIN", message=f"User '{user.username}' logged in successfully.")
    db.add(sys_log)
    db.commit()

    token = f"token_{user.id}_{uuid.uuid4().hex[:12]}"
    return {
        "access_token": token,
        "token_type": "bearer",
        "user": {
            "id": user.id,
            "username": user.username,
            "email": user.email,
            "role": user.role,
            "full_name": user.full_name
        }
    }

@app.post("/api/auth/register")
def register(req: RegisterRequest, db: Session = Depends(get_db)):
    if db.query(User).filter(User.username == req.username).first():
        raise HTTPException(status_code=400, detail="Username already exists")
    if db.query(User).filter(User.email == req.email).first():
        raise HTTPException(status_code=400, detail="Email already registered")

    user_id = f"usr_{uuid.uuid4().hex[:8]}"
    new_user = User(
        id=user_id,
        username=req.username,
        email=req.email,
        password_hash=hash_password(req.password),
        role=req.role or "Analyst",
        full_name=req.full_name or req.username
    )
    db.add(new_user)
    db.commit()

    return {"status": "success", "message": "Account created successfully", "user_id": user_id}

@app.post("/api/auth/reset-password")
def reset_password(req: PasswordResetRequest, db: Session = Depends(get_db)):
    user = db.query(User).filter(User.email == req.email).first()
    if not user:
        raise HTTPException(status_code=44, detail="Email address not found")
    
    user.password_hash = hash_password(req.new_password)
    db.commit()
    return {"status": "success", "message": "Password reset successfully"}

# File Upload & Analysis Workflow
@app.post("/api/analyze/upload")
async def analyze_file(
    file: UploadFile = File(...),
    username: str = Form("admin"),
    db: Session = Depends(get_db)
):
    try:
        temp_path = os.path.join("uploads", f"{uuid.uuid4().hex}_{file.filename}")
        content = await file.read()
        with open(temp_path, "wb") as f:
            f.write(content)

        # 1. Run Anti-Forensics Analysis Engine
        engine = AntiForensicsEngine(file_path=temp_path, filename=file.filename)
        forensic_results = engine.run_full_analysis()

        # 2. Run Dark Web Leak Validator Module
        validator = DarkWebLeakValidator(db_session=db)
        leak_results = validator.validate_hashes(forensic_results["hashes"])

        # 3. Run AI Copilot Module
        ai_summary = AICopilotEngine.generate_ai_summary(
            filename=file.filename,
            anti_forensics=forensic_results["anti_forensics"],
            leak_data=leak_results
        )

        report_id = f"rep_{uuid.uuid4().hex[:8]}"
        report = AnalysisReport(
            id=report_id,
            filename=file.filename,
            file_size=len(content),
            file_type=file.content_type or "application/octet-stream",
            md5=forensic_results["hashes"]["md5"],
            sha1=forensic_results["hashes"]["sha1"],
            sha256=forensic_results["hashes"]["sha256"],
            overall_risk_score=forensic_results["anti_forensics"]["risk_score"],
            severity=forensic_results["anti_forensics"]["severity"],
            metadata_json=json.dumps(forensic_results["metadata"]),
            anti_forensics_json=json.dumps(forensic_results["anti_forensics"]),
            leak_validation_json=json.dumps(leak_results),
            ai_summary_json=json.dumps(ai_summary),
            uploaded_by=username,
            status="Completed"
        )
        db.add(report)

        # Trigger Alerts if High Risk or Leak Found
        if leak_results.get("leak_found") or forensic_results["anti_forensics"]["risk_score"] >= 50:
            user = db.query(User).filter(User.username == username).first()
            user_id = user.id if user else "usr_admin"
            title = "CRITICAL: Data Leak Detected" if leak_results.get("leak_found") else "HIGH RISK: Anti-Forensics Threat"
            msg = f"File '{file.filename}' flagged. Severity: {forensic_results['anti_forensics']['severity']}. Risk Score: {forensic_results['anti_forensics']['risk_score']}/100."
            
            noti = Notification(
                id=f"not_{uuid.uuid4().hex[:8]}",
                user_id=user_id,
                title=title,
                message=msg,
                type="danger" if leak_results.get("leak_found") else "warning"
            )
            db.add(noti)

        # Audit Log
        sys_log = SystemLog(
            user_id=username,
            log_level="WARNING" if forensic_results["anti_forensics"]["risk_score"] >= 50 else "INFO",
            action="FILE_ANALYZED",
            message=f"Analyzed '{file.filename}'. Risk: {forensic_results['anti_forensics']['risk_score']}. Severity: {forensic_results['anti_forensics']['severity']}. Leak: {leak_results.get('leak_found')}."
        )
        db.add(sys_log)
        db.commit()

        # Clean up temp file
        if os.path.exists(temp_path):
            os.remove(temp_path)

        return {
            "report_id": report_id,
            "filename": file.filename,
            "hashes": forensic_results["hashes"],
            "risk_score": forensic_results["anti_forensics"]["risk_score"],
            "severity": forensic_results["anti_forensics"]["severity"],
            "metadata": forensic_results["metadata"],
            "anti_forensics": forensic_results["anti_forensics"],
            "leak_validation": leak_results,
            "ai_summary": ai_summary
        }
    except Exception as e:
        db.rollback()
        raise HTTPException(status_code=500, detail=f"Analysis failed: {str(e)}")

@app.post("/api/analyze/hash")
def analyze_hash(req: HashLookupRequest, db: Session = Depends(get_db)):
    h_val = req.hash_value.strip().lower()
    validator = DarkWebLeakValidator(db_session=db)
    leak_results = validator.validate_hashes({"sha256": h_val, "md5": h_val})
    return leak_results

# Reports API
@app.get("/api/reports")
def get_reports(
    q: Optional[str] = None,
    severity: Optional[str] = None,
    leak_status: Optional[str] = None,
    limit: int = 50,
    db: Session = Depends(get_db)
):
    query = db.query(AnalysisReport)
    if q:
        query = query.filter(
            (AnalysisReport.filename.ilike(f"%{q}%")) | 
            (AnalysisReport.sha256.ilike(f"%{q}%")) |
            (AnalysisReport.md5.ilike(f"%{q}%"))
        )
    if severity and severity != "All":
        query = query.filter(AnalysisReport.severity == severity)

    reports = query.order_by(desc(AnalysisReport.created_at)).limit(limit).all()
    
    result = []
    for r in reports:
        leak_data = json.loads(r.leak_validation_json) if r.leak_validation_json else {}
        if leak_status == "Leaked" and not leak_data.get("leak_found"):
            continue
        if leak_status == "Clean" and leak_data.get("leak_found"):
            continue

        result.append({
            "id": r.id,
            "filename": r.filename,
            "file_size": r.file_size,
            "file_type": r.file_type,
            "md5": r.md5,
            "sha256": r.sha256,
            "overall_risk_score": r.overall_risk_score,
            "severity": r.severity,
            "leak_found": leak_data.get("leak_found", False),
            "source_name": leak_data.get("source_name", "N/A"),
            "uploaded_by": r.uploaded_by,
            "created_at": str(r.created_at or "")
        })
    return result

@app.get("/api/reports/{report_id}")
def get_report_detail(report_id: str, db: Session = Depends(get_db)):
    r = db.query(AnalysisReport).filter(AnalysisReport.id == report_id).first()
    if not r:
        raise HTTPException(status_code=404, detail="Report not found")
    return {
        "id": r.id,
        "filename": r.filename,
        "file_size": r.file_size,
        "file_type": r.file_type,
        "hashes": {"md5": r.md5, "sha1": r.sha1, "sha256": r.sha256},
        "overall_risk_score": r.overall_risk_score,
        "severity": r.severity,
        "metadata": json.loads(r.metadata_json) if r.metadata_json else {},
        "anti_forensics": json.loads(r.anti_forensics_json) if r.anti_forensics_json else {},
        "leak_validation": json.loads(r.leak_validation_json) if r.leak_validation_json else {},
        "ai_summary": json.loads(r.ai_summary_json) if r.ai_summary_json else {},
        "uploaded_by": r.uploaded_by,
        "created_at": str(r.created_at or "")
    }

# Export Reports (CSV and PDF)
@app.get("/api/reports/{report_id}/export/csv")
def export_report_csv(report_id: str, db: Session = Depends(get_db)):
    r = db.query(AnalysisReport).filter(AnalysisReport.id == report_id).first()
    if not r:
        raise HTTPException(status_code=404, detail="Report not found")
    
    leak_data = json.loads(r.leak_validation_json) if r.leak_validation_json else {}
    csv_content = (
        "FIELD,VALUE\n"
        f"Report ID,{r.id}\n"
        f"Filename,{r.filename}\n"
        f"File Size (Bytes),{r.file_size}\n"
        f"MD5,{r.md5}\n"
        f"SHA-256,{r.sha256}\n"
        f"Risk Score,{r.overall_risk_score}\n"
        f"Severity,{r.severity}\n"
        f"Leak Found,{leak_data.get('leak_found', False)}\n"
        f"Breach Source,{leak_data.get('source_name', 'N/A')}\n"
        f"Uploaded By,{r.uploaded_by}\n"
        f"Analysis Date,{r.created_at}\n"
    )
    headers = {"Content-Disposition": f"attachment; filename=Forensic_Report_{r.id}.csv"}
    return Response(content=csv_content, media_type="text/csv", headers=headers)

@app.get("/api/reports/{report_id}/export/pdf")
def export_report_pdf(report_id: str, db: Session = Depends(get_db)):
    r = db.query(AnalysisReport).filter(AnalysisReport.id == report_id).first()
    if not r:
        raise HTTPException(status_code=404, detail="Report not found")

    metadata = json.loads(r.metadata_json) if r.metadata_json else {}
    af = json.loads(r.anti_forensics_json) if r.anti_forensics_json else {}
    leak = json.loads(r.leak_validation_json) if r.leak_validation_json else {}
    ai = json.loads(r.ai_summary_json) if r.ai_summary_json else {}

    html_content = f"""
    <!DOCTYPE html>
    <html>
    <head>
        <meta charset="utf-8"/>
        <title>Forensic Analysis Report - {r.filename}</title>
        <style>
            body {{ font-family: 'Segoe UI', Arial, sans-serif; background: #0f172a; color: #f8fafc; padding: 40px; }}
            .header {{ border-b: 2px solid #3b82f6; padding-bottom: 20px; margin-bottom: 30px; }}
            h1 {{ color: #38bdf8; margin: 0; font-size: 24px; }}
            .badge {{ display: inline-block; padding: 4px 12px; border-radius: 4px; font-weight: bold; font-size: 14px; }}
            .badge-critical {{ background: #7f1d1d; color: #fca5a5; border: 1px solid #ef4444; }}
            .badge-high {{ background: #7c2d12; color: #fdba74; border: 1px solid #f97316; }}
            .badge-low {{ background: #064e3b; color: #6ee7b7; border: 1px solid #10b981; }}
            .box {{ background: #1e293b; padding: 20px; border-radius: 8px; margin-bottom: 20px; border: 1px solid #334155; }}
            table {{ width: 100%; border-collapse: collapse; margin-top: 10px; }}
            th, td {{ padding: 10px; text-align: left; border-bottom: 1px solid #334155; font-size: 13px; }}
            th {{ color: #94a3b8; font-weight: 600; }}
            .mono {{ font-family: monospace; color: #38bdf8; }}
        </style>
    </head>
    <body>
        <div class="header">
            <h1>AEGIS FORENSICS | Official Audit Report</h1>
            <p style="color: #94a3b8; font-size: 13px;">Generated on {datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")}</p>
        </div>

        <div class="box">
            <h2>Executive Summary</h2>
            <p><strong>Target File:</strong> {r.filename} ({r.file_size} bytes)</p>
            <p><strong>Overall Risk Score:</strong> <span class="mono">{r.overall_risk_score} / 100</span></p>
            <p><strong>Threat Severity:</strong> <span class="badge badge-{r.severity.lower()}">{r.severity}</span></p>
            <p><strong>Dark Web Leak Match:</strong> <span style="color: {'#ef4444' if leak.get('leak_found') else '#10b981'}; font-weight: bold;">{'LEAK DETECTED (' + str(leak.get('source_name')) + ')' if leak.get('leak_found') else 'NO MATCH FOUND'}</span></p>
            <p style="margin-top: 15px; line-height: 1.5; color: #cbd5e1;">{ai.get('executive_summary', 'N/A')}</p>
        </div>

        <div class="box">
            <h2>Cryptographic Hashes</h2>
            <table>
                <tr><th>Algorithm</th><th>Hash Value</th></tr>
                <tr><td>MD5</td><td class="mono">{r.md5}</td></tr>
                <tr><td>SHA-1</td><td class="mono">{r.sha1}</td></tr>
                <tr><td>SHA-256</td><td class="mono">{r.sha256}</td></tr>
            </table>
        </div>

        <div class="box">
            <h2>Anti-Forensic Findings</h2>
            <table>
                <tr><th>Category</th><th>Severity</th><th>Finding Description</th></tr>
                {"".join([f"<tr><td>{f.get('category')}</td><td>{f.get('severity')}</td><td>{f.get('description')}</td></tr>" for f in af.get('findings', [])]) or "<tr><td colspan='3'>No anti-forensic anomalies observed.</td></tr>"}
            </table>
        </div>

        <div class="box">
            <h2>Recommended Incident Response Playbook</h2>
            <ul>
                {"".join([f"<li>{rec}</li>" for rec in af.get('recommendations', [])])}
            </ul>
        </div>
    </body>
    </html>
    """
    headers = {"Content-Disposition": f"inline; filename=Forensic_Report_{r.id}.html"}
    return Response(content=html_content, media_type="text/html", headers=headers)

# Dashboard Stats API
@app.get("/api/dashboard/stats")
def get_dashboard_stats(db: Session = Depends(get_db)):
    total_files = db.query(AnalysisReport).count()
    suspicious_files = db.query(AnalysisReport).filter(AnalysisReport.overall_risk_score >= 25).count()
    critical_files = db.query(AnalysisReport).filter(AnalysisReport.severity == "Critical").count()
    
    # Leak Count
    all_reports = db.query(AnalysisReport).all()
    leaked_count = 0
    for r in all_reports:
        leak_data = json.loads(r.leak_validation_json) if r.leak_validation_json else {}
        if leak_data.get("leak_found"):
            leaked_count += 1

    # Severity distribution
    low_count = db.query(AnalysisReport).filter(AnalysisReport.severity == "Low").count()
    medium_count = db.query(AnalysisReport).filter(AnalysisReport.severity == "Medium").count()
    high_count = db.query(AnalysisReport).filter(AnalysisReport.severity == "High").count()

    recent_history = db.query(AnalysisReport).order_by(desc(AnalysisReport.created_at)).limit(6).all()
    recent_list = []
    for r in recent_history:
        l_data = json.loads(r.leak_validation_json) if r.leak_validation_json else {}
        recent_list.append({
            "id": r.id,
            "filename": r.filename,
            "risk_score": r.overall_risk_score,
            "severity": r.severity,
            "leak_found": l_data.get("leak_found", False),
            "created_at": str(r.created_at or "")
        })

    return {
        "total_files_analyzed": total_files,
        "suspicious_files": suspicious_files,
        "critical_threats": critical_files,
        "leaked_files_detected": leaked_count,
        "clean_files": total_files - suspicious_files if total_files >= suspicious_files else 0,
        "severity_distribution": {
            "Low": low_count,
            "Medium": medium_count,
            "High": high_count,
            "Critical": critical_files
        },
        "recent_history": recent_list
    }

# Notifications API
@app.get("/api/notifications")
def get_notifications(username: str = "admin", db: Session = Depends(get_db)):
    user = db.query(User).filter(User.username == username).first()
    user_id = user.id if user else "usr_admin"
    notis = db.query(Notification).filter(Notification.user_id == user_id).order_by(desc(Notification.created_at)).limit(10).all()
    return [{
        "id": n.id,
        "title": n.title,
        "message": n.message,
        "type": n.type,
        "is_read": n.is_read,
        "created_at": str(n.created_at or "")
    } for n in notis]

# Admin Panel Endpoints
@app.get("/api/admin/users")
def admin_get_users(db: Session = Depends(get_db)):
    users = db.query(User).all()
    return [{
        "id": u.id,
        "username": u.username,
        "email": u.email,
        "role": u.role,
        "full_name": u.full_name,
        "is_active": u.is_active,
        "created_at": str(u.created_at or "")
    } for u in users]

@app.post("/api/admin/users/{user_id}/role")
def admin_update_role(user_id: str, req: RoleUpdateRequest, db: Session = Depends(get_db)):
    user = db.query(User).filter(User.id == user_id).first()
    if not user:
        raise HTTPException(status_code=404, detail="User not found")
    user.role = req.role
    db.commit()
    return {"status": "success", "message": f"Role updated to {req.role}"}

@app.get("/api/admin/intel")
def admin_get_intel(db: Session = Depends(get_db)):
    hashes = db.query(ThreatIntelHash).order_by(desc(ThreatIntelHash.created_at)).all()
    return [{
        "id": h.id,
        "hash_value": h.hash_value,
        "hash_type": h.hash_type,
        "source_name": h.source_name,
        "category": h.category,
        "date_detected": h.date_detected,
        "confidence_score": h.confidence_score,
        "impact_assessment": h.impact_assessment,
        "description": h.description
    } for h in hashes]

@app.post("/api/admin/intel")
def admin_add_intel(req: IntelHashCreateRequest, db: Session = Depends(get_db)):
    h_clean = req.hash_value.strip().lower()
    existing = db.query(ThreatIntelHash).filter(ThreatIntelHash.hash_value == h_clean).first()
    if existing:
        raise HTTPException(status_code=400, detail="Hash value already exists in Threat Intelligence DB")

    ti = ThreatIntelHash(
        id=f"ti_{uuid.uuid4().hex[:8]}",
        hash_value=h_clean,
        hash_type="SHA-256" if len(h_clean) == 64 else "MD5",
        source_name=req.source_name,
        category=req.category,
        date_detected=req.date_detected,
        confidence_score=req.confidence_score,
        impact_assessment=req.impact_assessment,
        description=req.description
    )
    db.add(ti)
    db.commit()
    return {"status": "success", "message": "Threat Intelligence IOC hash registered successfully"}

@app.get("/api/admin/logs")
def admin_get_logs(limit: int = 50, db: Session = Depends(get_db)):
    logs = db.query(SystemLog).order_by(desc(SystemLog.timestamp)).limit(limit).all()
    return [{
        "id": l.id,
        "user_id": l.user_id,
        "log_level": l.log_level,
        "action": l.action,
        "message": l.message,
        "timestamp": str(l.timestamp or "")
    } for l in logs]
