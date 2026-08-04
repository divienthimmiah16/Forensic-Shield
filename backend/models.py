from sqlalchemy import Column, String, Integer, Text, DateTime, ForeignKey
from sqlalchemy.sql import func
from .database import Base

class Tenant(Base):
    __tablename__ = "tenants"

    id = Column(String(64), primary_key=True, index=True)
    name = Column(String(255), nullable=False)
    created_at = Column(DateTime(timezone=True), server_default=func.now())

class Scan(Base):
    __tablename__ = "scans"

    id = Column(String(64), primary_key=True, index=True)
    tenant_id = Column(String(64), ForeignKey("tenants.id"), nullable=False)
    target_scope = Column(String(512), nullable=False)
    status = Column(String(32), default="Pending") # Pending, In-Progress, Completed, Aborted, Failed
    created_at = Column(DateTime(timezone=True), server_default=func.now())
    updated_at = Column(DateTime(timezone=True), server_default=func.now(), onupdate=func.now())

class AssetNode(Base):
    __tablename__ = "asset_nodes"

    id = Column(String(64), primary_key=True, index=True)
    scan_id = Column(String(64), ForeignKey("scans.id"), nullable=False)
    node_type = Column(String(64), nullable=False) # Inspection, Configuration Check, Vulnerability Scan, Report
    label = Column(String(255), nullable=False)
    status = Column(String(32), default="Pending") # Pending, In-Progress, Passed, Failed, Aborted
    parent_id = Column(String(64), nullable=True)
    details = Column(Text, nullable=True)
    created_at = Column(DateTime(timezone=True), server_default=func.now())
    updated_at = Column(DateTime(timezone=True), server_default=func.now(), onupdate=func.now())

class AuditLog(Base):
    __tablename__ = "audit_logs"

    id = Column(Integer, primary_key=True, index=True, autoincrement=True)
    scan_id = Column(String(64), ForeignKey("scans.id"), nullable=False)
    timestamp = Column(DateTime(timezone=True), server_default=func.now())
    log_level = Column(String(16), default="INFO")
    message = Column(Text, nullable=False)
