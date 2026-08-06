from sqlalchemy import Column, String, Integer, Text, DateTime, Float, Boolean, ForeignKey
from sqlalchemy.sql import func
from backend.database import Base

class User(Base):
    __tablename__ = "users"

    id = Column(String(64), primary_key=True, index=True)
    username = Column(String(64), unique=True, index=True, nullable=False)
    email = Column(String(128), unique=True, index=True, nullable=False)
    password_hash = Column(String(128), nullable=False)
    role = Column(String(32), default="Analyst") # Admin, Analyst, Viewer
    full_name = Column(String(128), nullable=True)
    is_active = Column(Boolean, default=True)
    created_at = Column(DateTime(timezone=True), server_default=func.now())

class AnalysisReport(Base):
    __tablename__ = "analysis_reports"

    id = Column(String(64), primary_key=True, index=True)
    filename = Column(String(255), nullable=False)
    file_size = Column(Integer, nullable=False)
    file_type = Column(String(64), nullable=False)
    md5 = Column(String(32), index=True, nullable=False)
    sha1 = Column(String(40), index=True, nullable=False)
    sha256 = Column(String(64), index=True, nullable=False)
    
    overall_risk_score = Column(Float, default=0.0) # 0 to 100
    severity = Column(String(32), default="Low") # Low, Medium, High, Critical
    
    metadata_json = Column(Text, nullable=True) # Extracted file metadata
    anti_forensics_json = Column(Text, nullable=True) # Forensic findings & flags
    leak_validation_json = Column(Text, nullable=True) # Leak match findings
    ai_summary_json = Column(Text, nullable=True) # AI analysis & mitigation
    
    uploaded_by = Column(String(64), nullable=False, default="system")
    status = Column(String(32), default="Completed")
    created_at = Column(DateTime(timezone=True), server_default=func.now())

class ThreatIntelHash(Base):
    __tablename__ = "threat_intel_hashes"

    id = Column(String(64), primary_key=True, index=True)
    hash_value = Column(String(64), unique=True, index=True, nullable=False) # SHA-256 or MD5
    hash_type = Column(String(16), default="SHA-256")
    source_name = Column(String(128), nullable=False) # e.g. COMB Breach, ShadowLeak 2025
    category = Column(String(64), nullable=False) # Darknet Market, Ransomware Leak Site, Corporate Exfiltration
    date_detected = Column(String(32), nullable=False)
    confidence_score = Column(Float, default=95.0)
    impact_assessment = Column(String(32), default="High")
    description = Column(Text, nullable=True)
    created_at = Column(DateTime(timezone=True), server_default=func.now())

class SystemLog(Base):
    __tablename__ = "system_logs"

    id = Column(Integer, primary_key=True, index=True, autoincrement=True)
    user_id = Column(String(64), nullable=True)
    log_level = Column(String(16), default="INFO") # INFO, WARNING, ERROR, CRITICAL
    action = Column(String(128), nullable=False)
    message = Column(Text, nullable=False)
    timestamp = Column(DateTime(timezone=True), server_default=func.now())

class Notification(Base):
    __tablename__ = "notifications"

    id = Column(String(64), primary_key=True, index=True)
    user_id = Column(String(64), nullable=False)
    title = Column(String(128), nullable=False)
    message = Column(Text, nullable=False)
    type = Column(String(32), default="info") # info, warning, danger, success
    is_read = Column(Boolean, default=False)
    created_at = Column(DateTime(timezone=True), server_default=func.now())
