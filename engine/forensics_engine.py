import os
import math
import hashlib
import zipfile
import re
import datetime
from typing import Dict, Any, List

class AntiForensicsEngine:
    """
    Automated Anti-Forensics Analysis Engine
    Detects timestomping, metadata stripping/wiping, hidden data/steganography,
    log deletion indicators, high-entropy encryption payloads, and file integrity anomalies.
    """

    MAGIC_BYTES = {
        "pdf": b"%PDF",
        "png": b"\x89PNG\r\n\x1a\n",
        "jpg": b"\xff\xd8\xff",
        "jpeg": b"\xff\xd8\xff",
        "zip": b"PK\x03\x04",
        "docx": b"PK\x03\x04",
        "xlsx": b"PK\x03\x04",
        "exe": b"MZ",
        "elf": b"\x7fELF",
        "gif": b"GIF8"
    }

    EOF_MARKERS = {
        "pdf": [b"%EOF", b"%EOF\r", b"%EOF\n", b"%EOF\r\n"],
        "png": [b"IEND\xaeB`\x82"],
        "jpg": [b"\xff\xd9"],
        "jpeg": [b"\xff\xd9"]
    }

    SUSPICIOUS_LOG_COMMANDS = [
        rb"wevtutil\s+cl",
        rb"Clear-EventLog",
        rb"rm\s+-rf\s+/var/log",
        rb"unset\s+HISTFILE",
        rb"history\s+-c",
        rb"del\s+/f\s+/q\s+.*\.log",
        rb"srm\s+",
        rb"shred\s+",
        rb"wipefile"
    ]

    def __init__(self, file_path: str, filename: str = ""):
        self.file_path = file_path
        self.filename = filename or os.path.basename(file_path)
        self.file_bytes = b""
        self.file_size = 0
        if os.path.exists(file_path):
            self.file_size = os.path.getsize(file_path)
            with open(file_path, "rb") as f:
                self.file_bytes = f.read()

    def calculate_hashes(self) -> Dict[str, str]:
        md5 = hashlib.md5(self.file_bytes).hexdigest()
        sha1 = hashlib.sha1(self.file_bytes).hexdigest()
        sha256 = hashlib.sha256(self.file_bytes).hexdigest()
        return {"md5": md5, "sha1": sha1, "sha256": sha256}

    def calculate_shannon_entropy(self) -> float:
        if not self.file_bytes:
            return 0.0
        byte_counts = [0] * 256
        for byte in self.file_bytes:
            byte_counts[byte] += 1

        entropy = 0.0
        length = len(self.file_bytes)
        for count in byte_counts:
            if count > 0:
                p = count / length
                entropy -= p * math.log2(p)
        return round(entropy, 4)

    def extract_metadata(self) -> Dict[str, Any]:
        ext = os.path.splitext(self.filename)[1].lower().replace(".", "")
        st = os.stat(self.file_path) if os.path.exists(self.file_path) else None

        created_time = datetime.datetime.fromtimestamp(st.st_ctime).isoformat() if st else "N/A"
        modified_time = datetime.datetime.fromtimestamp(st.st_mtime).isoformat() if st else "N/A"
        accessed_time = datetime.datetime.fromtimestamp(st.st_atime).isoformat() if st else "N/A"

        metadata = {
            "filename": self.filename,
            "file_extension": ext,
            "file_size_bytes": self.file_size,
            "created_time": created_time,
            "modified_time": modified_time,
            "accessed_time": accessed_time,
            "magic_bytes_hex": self.file_bytes[:8].hex().upper() if self.file_bytes else "",
            "is_archive": zipfile.is_zipfile(self.file_path) if os.path.exists(self.file_path) else False,
            "archive_contents": []
        }

        # Inspect ZIP / Office document structure
        if metadata["is_archive"]:
            try:
                with zipfile.ZipFile(self.file_path, "r") as zf:
                    file_list = zf.namelist()
                    metadata["archive_contents"] = file_list[:15]
                    metadata["archive_file_count"] = len(file_list)
                    if "[Content_Types].xml" in file_list:
                        metadata["document_type"] = "OpenXML Office Document"
            except Exception:
                metadata["archive_corrupt"] = True

        return metadata

    def analyze_anti_forensics(self) -> Dict[str, Any]:
        findings = []
        risk_score = 0
        ext = os.path.splitext(self.filename)[1].lower().replace(".", "")

        # 1. Magic Bytes Mismatch Check
        expected_magic = self.MAGIC_BYTES.get(ext)
        magic_mismatch = False
        if expected_magic and not self.file_bytes.startswith(expected_magic):
            magic_mismatch = True
            risk_score += 25
            findings.append({
                "category": "File Integrity Violation",
                "severity": "High",
                "title": "File Extension & Header Mismatch",
                "description": f"File extension .{ext} does not match magic bytes header. Header hex: {self.file_bytes[:4].hex().upper()}.",
                "indicator": "HEADER_MISMATCH"
            })

        # 2. Timestamp Tampering (Timestomping) Analysis
        st = os.stat(self.file_path) if os.path.exists(self.file_path) else None
        timestomping_detected = False
        if st:
            mtime = st.st_mtime
            ctime = st.st_ctime
            # Modified date earlier than creation date anomaly
            if mtime < ctime - 60:
                timestomping_detected = True
                risk_score += 30
                findings.append({
                    "category": "Timestamp Tampering",
                    "severity": "High",
                    "title": "Anomalous Modification Time (Timestomping)",
                    "description": "File modification timestamp precedes its creation timestamp by more than 60 seconds.",
                    "indicator": "CTIME_MTIME_INVERSION"
                })

            # Check for zeroed or uniform time (e.g. 00:00:00)
            dt = datetime.datetime.fromtimestamp(mtime)
            if dt.hour == 0 and dt.minute == 0 and dt.second == 0:
                timestomping_detected = True
                risk_score += 15
                findings.append({
                    "category": "Timestamp Tampering",
                    "severity": "Medium",
                    "title": "Rounded Zero Timestamp Pattern",
                    "description": "File timestamp is exactly rounded to 00:00:00, characteristic of automated timestomping tool execution.",
                    "indicator": "ZERO_TIMESTAMP_PATTERN"
                })

        # 3. High Entropy / Encryption Detection
        entropy = self.calculate_shannon_entropy()
        if entropy > 7.4:
            risk_score += 25
            findings.append({
                "category": "Encryption & Obfuscation",
                "severity": "High",
                "title": "High Shannon Entropy Payload Detected",
                "description": f"Shannon entropy score is {entropy}/8.0. Indicates encrypted payload, compressed archive, or obfuscated executable.",
                "indicator": "HIGH_ENTROPY"
            })

        # 4. Hidden Data / Steganography (Appended EOF Payload)
        hidden_data_detected = False
        if ext in self.EOF_MARKERS:
            found_eof = False
            for eof_sig in self.EOF_MARKERS[ext]:
                eof_pos = self.file_bytes.rfind(eof_sig)
                if eof_pos != -1:
                    found_eof = True
                    trailing_bytes = len(self.file_bytes) - (eof_pos + len(eof_sig))
                    if trailing_bytes > 64:
                        hidden_data_detected = True
                        risk_score += 35
                        findings.append({
                            "category": "Steganography / Hidden Data",
                            "severity": "Critical",
                            "title": "Appended Payload Past End-of-File (EOF)",
                            "description": f"Detected {trailing_bytes} bytes of hidden overlay data appended after the standard file EOF marker.",
                            "indicator": "OVERLAY_APPENDED_DATA"
                        })
                    break

        # 5. File Wiping Indicators (Zero-filled blocks & DoD Overwrite patterns)
        wiping_detected = False
        if len(self.file_bytes) > 512:
            null_count = self.file_bytes.count(b"\x00")
            null_ratio = null_count / len(self.file_bytes)
            if null_ratio > 0.65:
                wiping_detected = True
                risk_score += 30
                findings.append({
                    "category": "File Wiping & Secure Deletion",
                    "severity": "High",
                    "title": "High Null-Byte Density (Wiper Artifact)",
                    "description": f"File content consists of {round(null_ratio*100, 1)}% null bytes (0x00), matching disk wiping or partial zero-fill patterns.",
                    "indicator": "NULL_FILL_WIPING"
                })

        # 6. Log Deletion / Anti-Audit Command Detection
        log_deletion_detected = False
        for cmd_regex in self.SUSPICIOUS_LOG_COMMANDS:
            if re.search(cmd_regex, self.file_bytes, re.IGNORECASE):
                log_deletion_detected = True
                risk_score += 35
                findings.append({
                    "category": "Log Deletion / Anti-Audit",
                    "severity": "Critical",
                    "title": "Event Log Clearing Commands Discovered",
                    "description": "File contains script instructions for disabling audit logs or wiping system event logs.",
                    "indicator": "LOG_WIPING_COMMAND"
                })
                break

        # 7. Metadata Manipulation & Stripping
        metadata_stripped = False
        if ext in ["png", "jpg", "jpeg", "docx", "pdf"]:
            if b"ExifTool" in self.file_bytes or b"WipedBy" in self.file_bytes:
                metadata_stripped = True
                risk_score += 20
                findings.append({
                    "category": "Metadata Manipulation",
                    "severity": "Medium",
                    "title": "Metadata Sanitization Artifact Found",
                    "description": "Traces of automated metadata wiping utility tags identified in binary stream.",
                    "indicator": "EXIF_WIPER_TAG"
                })

        risk_score = min(100.0, float(risk_score))
        if risk_score >= 75:
            severity = "Critical"
        elif risk_score >= 50:
            severity = "High"
        elif risk_score >= 25:
            severity = "Medium"
        else:
            severity = "Low"

        recommendations = self.generate_recommendations(findings, severity)

        return {
            "risk_score": risk_score,
            "severity": severity,
            "entropy": entropy,
            "findings_count": len(findings),
            "findings": findings,
            "recommendations": recommendations,
            "flags": {
                "magic_mismatch": magic_mismatch,
                "timestomping": timestomping_detected,
                "hidden_overlay": hidden_data_detected,
                "wiping_artifacts": wiping_detected,
                "log_deletion": log_deletion_detected,
                "metadata_manipulated": metadata_stripped
            }
        }

    def generate_recommendations(self, findings: List[Dict[str, Any]], severity: str) -> List[str]:
        recs = []
        if severity in ["Critical", "High"]:
            recs.append("Isolate file in a sandbox environment immediately and halt automated execution.")
            recs.append("Isolate host machine from corporate network to prevent potential lateral movement.")

        has_overlay = any(f["indicator"] == "OVERLAY_APPENDED_DATA" for f in findings)
        if has_overlay:
            recs.append("Carve trailing overlay bytes past EOF marker for separate malware payload extraction.")

        has_wiping = any(f["indicator"] == "LOG_WIPING_COMMAND" for f in findings)
        if has_wiping:
            recs.append("Perform memory dump on target endpoints to recover volatile event logs and command history.")

        has_timestomp = any("Timestamp" in f["category"] for f in findings)
        if has_timestomp:
            recs.append("Cross-examine Master File Table ($MFT) $STANDARD_INFORMATION vs $FILE_NAME attributes for true timestamps.")

        if not recs:
            recs.append("No immediate threats detected. Retain file hashes in SIEM audit database for compliance tracking.")

        return recs

    def run_full_analysis(self) -> Dict[str, Any]:
        hashes = self.calculate_hashes()
        metadata = self.extract_metadata()
        anti_forensics = self.analyze_anti_forensics()

        return {
            "filename": self.filename,
            "hashes": hashes,
            "metadata": metadata,
            "anti_forensics": anti_forensics
        }
