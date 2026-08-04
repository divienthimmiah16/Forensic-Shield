-- Schema definition for AegisGuard Security Observability & Compliance Platform

CREATE TABLE IF NOT EXISTS tenants (
    id VARCHAR(64) PRIMARY KEY,
    name VARCHAR(255) NOT NULL,
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
);

CREATE TABLE IF NOT EXISTS scans (
    id VARCHAR(64) PRIMARY KEY,
    tenant_id VARCHAR(64) NOT NULL,
    target_scope VARCHAR(512) NOT NULL,
    status VARCHAR(32) NOT NULL DEFAULT 'Pending', -- Pending, In-Progress, Completed, Aborted, Failed
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    FOREIGN KEY (tenant_id) REFERENCES tenants(id)
);

CREATE TABLE IF NOT EXISTS asset_nodes (
    id VARCHAR(64) PRIMARY KEY,
    scan_id VARCHAR(64) NOT NULL,
    node_type VARCHAR(64) NOT NULL, -- Inspection, Configuration Check, Vulnerability Scan, Report
    label VARCHAR(255) NOT NULL,
    status VARCHAR(32) NOT NULL DEFAULT 'Pending', -- Pending, In-Progress, Passed, Failed, Aborted
    parent_id VARCHAR(64),
    details TEXT,
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    FOREIGN KEY (scan_id) REFERENCES scans(id)
);

CREATE TABLE IF NOT EXISTS audit_logs (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    scan_id VARCHAR(64) NOT NULL,
    timestamp TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    log_level VARCHAR(16) NOT NULL DEFAULT 'INFO',
    message TEXT NOT NULL,
    FOREIGN KEY (scan_id) REFERENCES scans(id)
);
