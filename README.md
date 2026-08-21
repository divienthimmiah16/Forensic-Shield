# ForensicShield - Automated Anti-Forensics Analysis & Dark Web File Leak Validator

**ForensicShield** is an AI-powered cybersecurity observability and digital forensics platform designed for security analysts, incident response teams, and forensic investigators. It detects sophisticated anti-forensics techniques in uploaded files and validates whether sensitive documents have appeared in known data breach datasets or threat intelligence sources.

---

## Key Features

### 1. File Upload & Forensic Analysis Module
- Drag-and-drop workspace supporting PDF, DOCX, XLSX, ZIP archives, images (PNG/JPG), executables, and raw log files.
- Automated calculation of cryptographic hashes: **MD5**, **SHA-1**, and **SHA-256**.
- Detailed metadata extraction and structure parsing.

### 2. Anti-Forensics Detection Engine
- **Timestamp Tampering (Timestomping)**: Detects modification vs. creation time anomalies (`ctime`/`mtime` inversions) and rounded `00:00:00` timestamps.
- **Metadata Manipulation & Stripping**: Identifies ExifTool wipe tags and stripped author metadata.
- **File Wiping Indicators**: Detects high null-byte density ($>65\%$) matching DoD 5220.22-M disk wiping patterns.
- **Log Deletion / Anti-Audit Commands**: Scans for embedded `wevtutil`, `Clear-EventLog`, `rm -rf /var/log`, and `unset HISTFILE` script commands.
- **Steganography & Hidden Data**: Identifies appended overlay payloads past standard End-of-File (EOF) markers (`%EOF`, `IEND`, `FF D9`).
- **High Shannon Entropy Analysis**: Computes bit entropy ($0.0 \rightarrow 8.0$) to flag encrypted payloads or packed executables.
- **Header Mismatches**: Validates extension against magic byte headers.

### 3. Dark Web Leak Validator
- Cross-references file hashes against authorized threat intelligence breach datasets (*COMB Darknet Exfiltrations*, *Ransomware Leak Sites*, *APT29 Feeds*).
- Provides Leak Detection Status (`LEAK_FOUND` / `NOT_FOUND`), confidence scores, breach source categories, and impact ratings.
- Standalone hash search bar for instant IOC lookups.

### 4. AI Forensic Copilot
- Natural language executive summary explaining technical risk score findings.
- Breakdown of detected anti-forensic tactics and anomaly severity.
- Automated Incident Response (IR) mitigation playbooks.

### 5. Downloadable Reports & History Search
- Searchable and filterable history table (by keyword, hash, severity level, or leak status).
- One-click export for **CSV Reports** and formatted **Printable PDF / HTML Audit Reports**.

### 6. User Management & Admin Panel
- Role-based access control (`Admin`, `Analyst`, `Viewer`).
- Threat Intelligence IOC Hash Database manager.
- Live platform system audit logs console.
- Real-time alert notification system for critical threats.

---

## Tech Stack

- **Backend**: Python 3.10+, FastAPI, Uvicorn, SQLAlchemy, SQLite
- **Frontend**: HTML5, Vanilla JavaScript, Tailwind CSS, Lucide Icons, Chart.js
- **Security & Analysis**: Shannon Entropy Math, OpenXML / Header Carving, SHA-256 / MD5 Hash Engine

---

## Quickstart Guide

### Prerequisites
- Python 3.10 or higher

### Installation & Execution

1. **Install Dependencies**:
   ```bash
   pip install fastapi uvicorn sqlalchemy python-multipart
   ```

2. **Launch Platform Server**:
   ```bash
   python -m uvicorn backend.main:app --host 0.0.0.0 --port 3000
   ```

3. **Access Application**:
   Open browser at [http://localhost:3000](http://localhost:3000)

### Default User Accounts

| Username | Password | Role |
| :--- | :--- | :--- |
| `admin` | `admin123` | **Admin** |
| `analyst` | `analyst123` | **Analyst** |
| `viewer` | `viewer123` | **Viewer** |
