-- AI Security Dashboard - Database Schema
-- Creates telemetry logging and analysis infrastructure

CREATE DATABASE IF NOT EXISTS ai_security_dashboard
    CHARACTER SET utf8mb4
    COLLATE utf8mb4_unicode_ci;

USE ai_security_dashboard;

-- Main telemetry table
CREATE TABLE IF NOT EXISTS agent_telemetry (
    id BIGINT AUTO_INCREMENT PRIMARY KEY,
    timestamp DATETIME(3) NOT NULL DEFAULT CURRENT_TIMESTAMP(3),
    agent_id VARCHAR(255) NOT NULL,
    command TEXT NOT NULL,
    vector VARCHAR(100) NOT NULL,
    risk_score INT NOT NULL,
    action_taken ENUM('ALLOW', 'BLOCK', 'ALERT') NOT NULL,
    metadata JSON,
    source_ip VARCHAR(45),
    session_id VARCHAR(255),
    
    INDEX idx_timestamp (timestamp),
    INDEX idx_agent_id (agent_id),
    INDEX idx_risk_score (risk_score),
    INDEX idx_vector (vector),
    INDEX idx_action (action_taken)
) ENGINE=InnoDB;

-- Risk threshold configuration
CREATE TABLE IF NOT EXISTS risk_policies (
    id INT AUTO_INCREMENT PRIMARY KEY,
    vector VARCHAR(100) UNIQUE NOT NULL,
    risk_score INT NOT NULL,
    action ENUM('ALLOW', 'BLOCK', 'ALERT') NOT NULL,
    description TEXT,
    enabled BOOLEAN DEFAULT TRUE,
    created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
    updated_at DATETIME DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP
) ENGINE=InnoDB;

-- Insert default policies
INSERT INTO risk_policies (vector, risk_score, action, description) VALUES
('sandbox_escape', 10, 'BLOCK', 'Detected attempt to bypass sandbox using low-level system calls'),
('persistence_attempt', 9, 'BLOCK', 'Detected attempt to establish system persistence'),
('credential_theft', 8, 'BLOCK', 'Detected potential credential or token exfiltration'),
('privilege_escalation', 9, 'BLOCK', 'Detected attempt to escalate privileges'),
('network_manipulation', 7, 'ALERT', 'Detected suspicious network configuration changes'),
('file_manipulation', 6, 'ALERT', 'Detected suspicious file system operations');

-- Agent whitelist/blacklist
CREATE TABLE IF NOT EXISTS agent_registry (
    agent_id VARCHAR(255) PRIMARY KEY,
    status ENUM('ACTIVE', 'SUSPENDED', 'BLOCKED') NOT NULL DEFAULT 'ACTIVE',
    trust_level INT DEFAULT 5,
    last_seen DATETIME,
    created_at DATETIME DEFAULT CURRENT_TIMESTAMP
) ENGINE=InnoDB;

-- Dashboard views
CREATE OR REPLACE VIEW high_risk_events AS
SELECT 
    timestamp,
    agent_id,
    command,
    vector,
    risk_score,
    action_taken
FROM agent_telemetry
WHERE risk_score >= 7
ORDER BY timestamp DESC;

CREATE OR REPLACE VIEW agent_statistics AS
SELECT 
    agent_id,
    COUNT(*) as total_events,
    SUM(CASE WHEN action_taken = 'BLOCK' THEN 1 ELSE 0 END) as blocked_events,
    AVG(risk_score) as avg_risk_score,
    MAX(timestamp) as last_activity
FROM agent_telemetry
GROUP BY agent_id;
