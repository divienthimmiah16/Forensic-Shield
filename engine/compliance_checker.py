import time
import json
import logging
from typing import Callable, Optional

logger = logging.getLogger("AegisComplianceChecker")
logger.setLevel(logging.INFO)

# In-memory or Redis abort state tracking
ABORT_REGISTRY = set()

def set_abort_flag(scan_id: str):
    ABORT_REGISTRY.add(scan_id)

def is_aborted(scan_id: str) -> bool:
    return scan_id in ABORT_REGISTRY

class ComplianceCheckerEngine:
    def __init__(self, scan_id: str, target_scope: str, update_node_callback: Optional[Callable] = None, log_callback: Optional[Callable] = None):
        self.scan_id = scan_id
        self.target_scope = target_scope
        self.update_node_callback = update_node_callback
        self.log_callback = log_callback

    def log(self, message: str, level: str = "INFO"):
        logger.info(f"[{self.scan_id}] {level}: {message}")
        if self.log_callback:
            self.log_callback(self.scan_id, message, level)

    def update_node(self, node_id: str, status: str, details: str):
        if self.update_node_callback:
            self.update_node_callback(self.scan_id, node_id, status, details)

    def run_assessment(self):
        self.log(f"Initializing Compliance Assessment engine for scope: {self.target_scope}")

        nodes = [
            {"id": f"{self.scan_id}_node_1", "type": "Inspection", "label": "Scope & API Spec Parsing", "parent_id": None},
            {"id": f"{self.scan_id}_node_2", "type": "Configuration Check", "label": "TLS & Auth Policy Audit", "parent_id": f"{self.scan_id}_node_1"},
            {"id": f"{self.scan_id}_node_3", "type": "Vulnerability Scan", "label": "OWASP Top 10 & API Endpoint Scan", "parent_id": f"{self.scan_id}_node_2"},
            {"id": f"{self.scan_id}_node_4", "type": "Report", "label": "Compliance Verification & Report Generation", "parent_id": f"{self.scan_id}_node_3"},
        ]

        # Initialize all nodes to Pending
        for n in nodes:
            self.update_node(n["id"], "Pending", f"Step queued: {n['label']}")

        for idx, node in enumerate(nodes):
            # Check abort status prior to running step
            if is_aborted(self.scan_id):
                self.log(f"Emergency stop detected! Aborting execution before node: {node['label']}", level="WARNING")
                # Mark current and remaining nodes as Aborted
                for remain in nodes[idx:]:
                    self.update_node(remain["id"], "Aborted", "Execution halted by emergency stop button.")
                return "Aborted"

            node_id = node["id"]
            node_label = node["label"]

            self.log(f"Starting step {idx+1}/{len(nodes)}: {node_label}...")
            self.update_node(node_id, "In-Progress", f"Executing check for {node_label}")

            time.sleep(1.5)

            # Check abort status again during/after sleep
            if is_aborted(self.scan_id):
                self.log(f"Emergency stop received while executing node: {node_label}", level="WARNING")
                for remain in nodes[idx:]:
                    self.update_node(remain["id"], "Aborted", "Execution halted by emergency stop button.")
                return "Aborted"

            # Node simulation outcome
            status = "Passed"
            details = f"Verified standard security baseline for {node_label} against target {self.target_scope}."
            self.update_node(node_id, status, details)
            self.log(f"Completed step: {node_label} -> Status: {status}")

        self.log("Compliance Assessment finished successfully. Report generated.", level="INFO")
        return "Completed"
