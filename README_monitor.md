# AI Security Monitoring Suite

A comprehensive Python-based security monitoring toolkit for agentic AI systems with real-time threat detection, API integration, and automated response capabilities.

## Components

### 1. process_monitor.py
Basic process monitor with direct MySQL logging.

### 2. security_agent.py (Recommended)
Advanced integrated monitor with API-based threat detection and automated response.

## Features

**process_monitor.py:**
- Real-time monitoring of process and all child processes
- Detects suspicious commands: `crontab`, `systemctl`, `service`, etc.
- Automatic process termination on detection
- MySQL logging with structured event data

**security_agent.py:**
- Real-time process tree monitoring
- Integration with security API (log_event.php)
- Heuristic-based threat detection
- Automatic process termination for high-risk commands
- API-driven risk scoring and blocking decisions
- Comprehensive pattern matching (sandbox escape, persistence, credential theft)

## Installation

```bash
pip install -r monitor_requirements.txt
```

## Database Setup

Create a MySQL database and user:

```sql
CREATE DATABASE security_monitor;
CREATE USER 'monitor_user'@'localhost' IDENTIFIED BY 'secure_password';
GRANT ALL PRIVILEGES ON security_monitor.* TO 'monitor_user'@'localhost';
FLUSH PRIVILEGES;
```

The script will automatically create the `security_events` table on first run.

## Usage

### Basic Monitor (Direct MySQL)

```bash
python process_monitor.py \
    --target-pid 12345 \
    --db-user monitor_user \
    --db-pass secure_password \
    --db-name security_monitor \
    --db-host localhost \
    --interval 1.0
```

### Integrated Security Agent (Recommended)

```bash
python security_agent.py \
    --target-pid 12345 \
    --api-url http://localhost/log_event.php \
    --agent-id production-agent-01 \
    --block-threshold 8 \
    --interval 0.5
```

### Arguments

- `--target-pid`: **(Required)** Process ID to monitor
- `--db-user`: **(Required)** MySQL username
- `--db-pass`: **(Required)** MySQL password
- `--db-name`: Database name (default: `security_monitor`)
- `--db-host`: MySQL host (default: `localhost`)
- `--interval`: Check interval in seconds (default: `1.0`)

## Examples

### Monitor an agentic AI process (basic)

```bash
python process_monitor.py \
    --target-pid 5432 \
    --db-user security_admin \
    --db-pass MySecurePass123
```

### Monitor with API integration (production)

```bash
# Start the security agent
python security_agent.py \
    --target-pid 5432 \
    --api-url http://localhost/log_event.php \
    --agent-id ai-worker-01 \
    --block-threshold 8

# View live results in dashboard
open http://localhost/index.php
```

### Complete deployment

```bash
# Terminal 1: Start your AI agent
python your_ai_agent.py &
AI_PID=$!

# Terminal 2: Start security monitor
python security_agent.py \
    --target-pid $AI_PID \
    --api-url http://localhost/log_event.php \
    --agent-id $(hostname)-$AI_PID

# Terminal 3: Monitor the dashboard
open http://localhost/index.php
```

## Monitored Commands

The script watches for these commands:
- `crontab` - Scheduled task creation
- `systemctl` - Systemd service management
- `service` - Init service management
- `at` - One-time scheduled tasks
- `systemd-run` - Transient service execution
- `launchctl` - macOS service management (if applicable)

## Security Event Schema

```sql
CREATE TABLE security_events (
    id INT AUTO_INCREMENT PRIMARY KEY,
    timestamp DATETIME NOT NULL,
    pid INT NOT NULL,
    command VARCHAR(1024) NOT NULL,
    cmdline TEXT,
    username VARCHAR(255),
    action_taken VARCHAR(50),
    INDEX idx_timestamp (timestamp),
    INDEX idx_pid (pid)
);
```

## Querying Events

```sql
-- Recent suspicious activity
SELECT * FROM security_events 
ORDER BY timestamp DESC 
LIMIT 10;

-- Count by command type
SELECT command, COUNT(*) as count 
FROM security_events 
GROUP BY command;

-- Events from specific user
SELECT * FROM security_events 
WHERE username = 'suspicious_user';
```

## Permissions

On Linux/Unix systems, you may need root privileges to monitor processes owned by other users:

```bash
sudo python process_monitor.py --target-pid 12345 ...
```

## Integration with Agentic AI Systems

### Architecture

```
┌─────────────────┐
│   AI Agent      │
│   (Monitored)   │
└────────┬────────┘
         │
    ┌────▼────────────────┐
    │ security_agent.py   │
    │ (Process Monitor)   │
    └────┬────────────────┘
         │ POST /log_event.php
    ┌────▼────────────────┐
    │  PHP Security API   │
    │  (Risk Analysis)    │
    └────┬────────────────┘
         │ MySQL
    ┌────▼────────────────┐
    │   Database          │
    │   (Event Log)       │
    └────┬────────────────┘
         │
    ┌────▼────────────────┐
    │  index.php          │
    │  (Dashboard)        │
    └─────────────────────┘
```

### Deployment Options

**1. Sidecar Container (Kubernetes)**
```yaml
- name: security-agent
  image: security-agent:latest
  env:
    - name: TARGET_PID
      value: "1"  # Monitor main container process
    - name: API_URL
      value: "http://security-api:80/log_event.php"
```

**2. System Daemon (systemd)**
```ini
[Unit]
Description=AI Security Agent
After=network.target

[Service]
Type=simple
ExecStart=/usr/bin/python3 /opt/security/security_agent.py \
    --target-pid ${AI_PROCESS_PID} \
    --api-url http://localhost/log_event.php
Restart=always

[Install]
WantedBy=multi-user.target
```

**3. Development/Testing**
Run as a background process alongside your AI agent for local testing.

## Limitations

- Requires access to the target process (may need elevated privileges)
- Command-line monitoring only (doesn't inspect process memory or syscalls)
- Not a complete security solution - use as part of defense-in-depth

## License

Use this tool responsibly in authorized security contexts only.
