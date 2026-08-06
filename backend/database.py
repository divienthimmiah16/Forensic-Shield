import os
import hashlib
import uuid
from sqlalchemy import create_engine
from sqlalchemy.ext.declarative import declarative_base
from sqlalchemy.orm import sessionmaker

DATABASE_URL = os.getenv("DATABASE_URL", "sqlite:///./aegis_guard.db")

engine = create_engine(
    DATABASE_URL, 
    connect_args={"check_same_thread": False} if "sqlite" in DATABASE_URL else {}
)

SessionLocal = sessionmaker(autocommit=False, autoflush=False, bind=engine)

Base = declarative_base()

def get_db():
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()

def hash_password(password: str) -> str:
    return hashlib.sha256(password.encode("utf-8")).hexdigest()

def init_db_seeds():
    from backend.models import User, ThreatIntelHash, AnalysisReport, SystemLog, Notification
    Base.metadata.create_all(bind=engine)
    db = SessionLocal()
    try:
        # Seed Users
        if not db.query(User).filter(User.username == "admin").first():
            admin_user = User(
                id=f"usr_{uuid.uuid4().hex[:8]}",
                username="admin",
                email="admin@cybersec.corp",
                password_hash=hash_password("admin123"),
                role="Admin",
                full_name="Chief Security Officer",
                is_active=True
            )
            db.add(admin_user)

        if not db.query(User).filter(User.username == "analyst").first():
            analyst_user = User(
                id=f"usr_{uuid.uuid4().hex[:8]}",
                username="analyst",
                email="analyst@cybersec.corp",
                password_hash=hash_password("analyst123"),
                role="Analyst",
                full_name="Senior Forensic Analyst",
                is_active=True
            )
            db.add(analyst_user)

        if not db.query(User).filter(User.username == "viewer").first():
            viewer_user = User(
                id=f"usr_{uuid.uuid4().hex[:8]}",
                username="viewer",
                email="auditor@cybersec.corp",
                password_hash=hash_password("viewer123"),
                role="Viewer",
                full_name="Compliance Auditor",
                is_active=True
            )
            db.add(viewer_user)

        # Seed Threat Intel Hashes
        sample_hashes = [
            {
                "hash_value": "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
                "source_name": "COMB Darknet Exfiltration Dump",
                "category": "Darknet Forum Leak",
                "date_detected": "2025-11-14",
                "confidence_score": 99.4,
                "impact_assessment": "Critical",
                "description": "Exfiltrated credential matrix and corporate document archive discovered on BlackHat TOR forum."
            },
            {
                "hash_value": "5d41402abc4b2a76b9719d911017c592", # MD5 hello
                "source_name": "ShadowLeak VIP Ransomware Collection",
                "category": "Ransomware Exfiltration",
                "date_detected": "2026-02-01",
                "confidence_score": 96.0,
                "impact_assessment": "High",
                "description": "Internal financial spreadsheets stolen during LockBit 4.0 ransomware operation."
            },
            {
                "hash_value": "8c6976e5b5410415bde908bd4dee15dfb167a9c873fc4bb8a81f6f2ab448a918", # SHA-256 admin
                "source_name": "APT29 State Threat Intelligence Feed",
                "category": "State Threat Intel",
                "date_detected": "2026-04-18",
                "confidence_score": 98.7,
                "impact_assessment": "Critical",
                "description": "Weaponized stealth document with anti-forensic timestomping used in targeted cyber espionage."
            },
            {
                "hash_value": "098f6bcd4621d373cade4e832627b4f6", # MD5 test
                "source_name": "BreachedForums Exfiltrated DB",
                "category": "Breached Database",
                "date_detected": "2026-01-09",
                "confidence_score": 92.5,
                "impact_assessment": "Medium",
                "description": "Compromised employee directory metadata dump found on illicit underground market."
            }
        ]

        for intel in sample_hashes:
            if not db.query(ThreatIntelHash).filter(ThreatIntelHash.hash_value == intel["hash_value"]).first():
                ti = ThreatIntelHash(
                    id=f"ti_{uuid.uuid4().hex[:8]}",
                    hash_value=intel["hash_value"],
                    hash_type="SHA-256" if len(intel["hash_value"]) == 64 else "MD5",
                    source_name=intel["source_name"],
                    category=intel["category"],
                    date_detected=intel["date_detected"],
                    confidence_score=intel["confidence_score"],
                    impact_assessment=intel["impact_assessment"],
                    description=intel["description"]
                )
                db.add(ti)

        db.commit()
    except Exception as e:
        print("Error seeding database:", e)
        db.rollback()
    finally:
        db.close()
