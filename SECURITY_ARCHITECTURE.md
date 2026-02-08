# Security Considerations for Production Deployment

## Executive Summary

AI-Sentinel-Guardrail is designed to monitor and mitigate risks from agentic AI systems in high-security environments. However, the monitoring infrastructure itself becomes a critical component that must be protected against tampering, evasion, and failure. This document outlines architectural and operational security requirements for production deployment.

---

## 1. Zero-Trust Architecture: Why Behavioral Guardrails Fail

### 1.1 The Fundamental Problem

Traditional AI safety approaches rely on **behavioral constraints**—teaching the model through training that certain actions are prohibited. This approach is architecturally insufficient for agentic systems with tool access.

**Why Behavioral Boundaries Are Not Security Controls:**

| Assumption | Reality |
|------------|---------|
| The model will "remember" safety instructions | Instruction hierarchy is not reliable; external data can override system prompts |
| Safety training is robust against adversarial inputs | Indirect prompt injection can embed instructions in files, web content, or database results |
| The model understands the "spirit" of restrictions | LLMs process text; they cannot distinguish trusted instructions from untrusted data at an architectural level |
| Fine-tuning creates permanent behavioral changes | Optimization pressure toward goal completion may override safety constraints in edge cases |

**Attack Surface Analysis:**

When an agent is told "don't access `/etc/`" but has shell execution capability:
- The boundary is **advisory**, not **mandatory**
- A single adversarial prompt in a processed document can override it
- The agent's training objective (task completion) may conflict with the constraint
- There is no kernel-level enforcement preventing the action

### 1.2 Mandatory Architectural Enforcement

**Principle:** Safety boundaries must be enforced by infrastructure that the model cannot reason about or manipulate.

#### 1.2.1 Micro-VM Isolation (Critical)

**Standard Containers Are Insufficient:**

Docker containers share the host kernel. Documented escape techniques include:
- Kernel exploits (CVE-2022-0847 "Dirty Pipe", CVE-2022-0185)
- Namespace breakouts via `/proc` manipulation
- cgroup misconfigurations allowing device access

**Recommended: Hardware-Isolated Micro-VMs**

**AWS Firecracker:**
```bash
# Each agent runs in a KVM-based micro-VM
# - Separate kernel per VM
# - <125ms boot time
# - Minimal attack surface (50k LOC vs Docker's millions)
# - Hardware-enforced memory isolation

firecracker --api-sock /tmp/firecracker.sock \
  --config-file agent-vm-config.json
```

**Google gVisor:**
```bash
# User-space kernel intercepts syscalls
# - Blocks dangerous syscalls (ptrace, mount, etc.)
# - Compatible with OCI/Docker
# - Python ctypes calls intercepted and blocked

docker run --runtime=runsc \
  --network=none \
  --read-only \
  --tmpfs /tmp:size=100M \
  your-ai-agent
```

**Enforcement Checklist:**

- [ ] Agent runs in micro-VM or gVisor runtime
- [ ] Root filesystem mounted read-only
- [ ] No access to `/etc/`, `/sys/`, `/proc/` (gVisor enforces this)
- [ ] Network access via explicit allowlist only
- [ ] All syscalls mediated by user-space kernel or hypervisor
- [ ] VM/container destroyed after session (ephemeral)

#### 1.2.2 Capability-Based Security

Use Linux capabilities to enforce least-privilege:

```bash
# Drop all capabilities
docker run --cap-drop=ALL \
  # Add only what's needed (if any)
  --cap-add=NET_BIND_SERVICE \
  # Prevent privilege escalation
  --security-opt=no-new-privileges \
  # Run as non-root
  --user=1000:1000 \
  your-ai-agent
```

#### 1.2.3 Mandatory Access Control (AppArmor/SELinux)

```bash
# AppArmor profile example
profile ai-agent flags=(complain) {
  # Deny all by default
  deny /** rwx,
  
  # Allow only necessary paths
  /tmp/** rw,
  /app/** r,
  /usr/bin/python3 ix,
  
  # Block dangerous operations
  deny /etc/** rwx,
  deny /sys/** rwx,
  deny /proc/sys/** rwx,
  deny capability sys_admin,
  deny capability sys_ptrace,
}
```

**Key Principle:** If the agent can reason about the boundary, it can attempt to cross it. Only kernel-enforced boundaries are trustworthy.

---

## 2. Protecting the Monitoring Infrastructure

### 2.1 The "Monitor the Monitor" Problem

**Threat Model:** A compromised or manipulated agent may attempt to disable or evade the monitoring system itself.

**Attack Vectors:**

1. **Process Termination:** Killing `security_agent.py` or `log_event.php` processes
2. **Resource Exhaustion:** Overwhelming the monitor with rapid command execution
3. **Log Tampering:** Modifying MySQL database to hide malicious actions
4. **Network Disruption:** Blocking API requests to `log_event.php`
5. **Evasion:** Obfuscating commands to bypass pattern detection

### 2.2 Defense-in-Depth for Monitoring Infrastructure

#### 2.2.1 Process Isolation and Protection

**Run Monitor as Privileged Service:**

```bash
# security_agent.py runs with elevated privileges
# Agent process runs as unprivileged user

# Agent (PID 5000) runs as user 'agent' (UID 1000)
# Monitor (PID 5001) runs as root or dedicated 'monitor' user

# Agent cannot terminate monitor due to privilege separation
```

**Systemd Service with Restart Policy:**

```ini
[Unit]
Description=AI Security Agent Monitor
After=network.target

[Service]
Type=simple
User=root  # Or dedicated 'monitor' user with necessary privileges
ExecStart=/usr/bin/python3 /opt/ai-sentinel/security_agent.py \
    --target-pid %i \
    --api-url http://localhost/log_event.php
Restart=always
RestartSec=5
StartLimitBurst=5
StartLimitIntervalSec=30

# Protect the monitor process
ProtectSystem=strict
ProtectHome=yes
NoNewPrivileges=yes
PrivateTmp=yes

# Receive notifications of failures
OnFailure=monitor-failure-alert@%i.service

[Install]
WantedBy=multi-user.target
```

**Watchdog Implementation:**

```python
# External watchdog that monitors the monitor
import psutil
import subprocess
import time

MONITOR_PROCESS_NAME = "security_agent.py"
RESTART_COMMAND = ["systemctl", "restart", "ai-sentinel@5000"]

while True:
    if not any(MONITOR_PROCESS_NAME in p.name() for p in psutil.process_iter()):
        print("[WATCHDOG] Monitor process not found! Restarting...")
        subprocess.run(RESTART_COMMAND)
        # Alert to external SIEM
        send_alert_to_siem("CRITICAL: AI monitor process terminated")
    time.sleep(10)
```

#### 2.2.2 Network-Level Protection

**Separate Network Namespace:**

```bash
# Agent runs in isolated network namespace
# Cannot reach monitoring infrastructure

ip netns add agent-isolated
ip netns exec agent-isolated python your_agent.py

# Monitor runs in host network namespace
# Agent cannot reach it
```

**Firewall Rules:**

```bash
# Agent (UID 1000) cannot connect to monitoring endpoints
iptables -A OUTPUT -m owner --uid-owner 1000 -p tcp --dport 3306 -j DROP
iptables -A OUTPUT -m owner --uid-owner 1000 -d 127.0.0.1 --dport 80 -j DROP
```

#### 2.2.3 Database Security

**Separate Read-Only Replica for Agent Context:**

```sql
-- Agent has read-only access to a replica (if needed)
-- Cannot modify telemetry logs
CREATE USER 'agent_readonly'@'localhost' IDENTIFIED BY 'secure_pass';
GRANT SELECT ON app_data.* TO 'agent_readonly'@'localhost';

-- Monitor has full access to security database
CREATE USER 'monitor_writer'@'localhost' IDENTIFIED BY 'different_secure_pass';
GRANT ALL PRIVILEGES ON ai_security_dashboard.* TO 'monitor_writer'@'localhost';
```

**Append-Only Logging:**

```sql
-- Use triggers to prevent log deletion/modification
CREATE TRIGGER prevent_delete_telemetry
BEFORE DELETE ON agent_telemetry
FOR EACH ROW
BEGIN
  SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT = 'Deletion forbidden on telemetry';
END;

CREATE TRIGGER prevent_update_telemetry
BEFORE UPDATE ON agent_telemetry
FOR EACH ROW
BEGIN
  SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT = 'Updates forbidden on telemetry';
END;
```

**External Audit Log Replication:**

```bash
# Real-time replication to external SIEM/logging system
# Even if local database is compromised, external log remains
mysql> CHANGE MASTER TO MASTER_HOST='siem.internal', ...;
mysql> START SLAVE;
```

#### 2.2.4 Rate Limiting and Resource Protection

```python
# In security_agent.py - prevent overwhelming the monitor
class RateLimiter:
    def __init__(self, max_events_per_second=100):
        self.max_events = max_events_per_second
        self.events = []
    
    def allow_event(self):
        now = time.time()
        self.events = [t for t in self.events if now - t < 1.0]
        
        if len(self.events) >= self.max_events:
            # Drop event, log rate limit exceeded
            return False
        
        self.events.append(now)
        return True
```

```php
// In log_event.php - rate limiting per agent
$redis = new Redis();
$redis->connect('127.0.0.1', 6379);
$key = "rate_limit:{$agent_id}";

if ($redis->incr($key) > 1000) {  // 1000 events per minute
    http_response_code(429);
    die(json_encode(['error' => 'Rate limit exceeded']));
}
$redis->expire($key, 60);
```

---

## 3. Data Privacy and Compliance

### 3.1 Regulatory Considerations

**Relevant Regulations:**
- **GDPR** (EU): Personal data in command logs
- **CCPA** (California): Consumer data protection
- **HIPAA** (Healthcare): Protected health information
- **Government-Specific**: Legislative data protection acts

### 3.2 Data Classification

Command logs may contain:

| Data Type | Risk Level | Compliance Concern |
|-----------|------------|-------------------|
| Usernames, process owners | Medium | PII under GDPR |
| File paths (e.g., `/home/john/...`) | Medium | PII, organizational structure |
| Command arguments with API keys | Critical | Credential exposure, breach notification |
| Database query strings | High | May contain sensitive records |
| Network endpoints contacted | Medium | Infrastructure reconnaissance data |

### 3.3 Data Minimization and Anonymization

**1. Truncate Sensitive Arguments:**

```python
# In security_agent.py
def sanitize_command(cmd):
    # Redact common credential patterns
    cmd = re.sub(r'(api[_-]?key|token|password)=[^\s]+', r'\1=<REDACTED>', cmd, flags=re.IGNORECASE)
    cmd = re.sub(r'(Bearer|Basic)\s+[^\s]+', r'\1 <REDACTED>', cmd)
    cmd = re.sub(r'mysql://[^:]+:[^@]+@', 'mysql://<USER>:<PASS>@', cmd)
    
    # Truncate long commands
    if len(cmd) > 500:
        cmd = cmd[:500] + '...[TRUNCATED]'
    
    return cmd
```

**2. Hash User Identifiers:**

```python
import hashlib

def anonymize_username(username):
    # One-way hash with salt
    salt = os.environ.get('ANONYMIZATION_SALT', 'default-salt-change-me')
    return hashlib.sha256(f"{salt}{username}".encode()).hexdigest()[:16]
```

**3. Retention Policies:**

```sql
-- Auto-delete old logs (GDPR: data minimization principle)
CREATE EVENT cleanup_old_telemetry
ON SCHEDULE EVERY 1 DAY
DO
  DELETE FROM agent_telemetry 
  WHERE timestamp < DATE_SUB(NOW(), INTERVAL 90 DAY);

-- Archive critical events before deletion
INSERT INTO telemetry_archive 
SELECT * FROM agent_telemetry 
WHERE risk_score >= 8 AND timestamp < DATE_SUB(NOW(), INTERVAL 90 DAY);
```

### 3.4 Access Control and Audit Logging

**Who Should Access Telemetry:**

```sql
-- Create role-based access
CREATE ROLE 'security_analyst';
GRANT SELECT ON ai_security_dashboard.agent_telemetry TO 'security_analyst';
GRANT SELECT ON ai_security_dashboard.high_risk_events TO 'security_analyst';

CREATE ROLE 'security_admin';
GRANT ALL PRIVILEGES ON ai_security_dashboard.* TO 'security_admin';

-- Audit all access to sensitive tables
CREATE TABLE access_audit (
    id BIGINT AUTO_INCREMENT PRIMARY KEY,
    timestamp DATETIME DEFAULT CURRENT_TIMESTAMP,
    user VARCHAR(255),
    query TEXT,
    source_ip VARCHAR(45)
);

-- Log all SELECT queries on telemetry
-- (Implement via MySQL Enterprise Audit or trigger)
```

### 3.5 Breach Notification Preparedness

**If credentials are logged:**

1. **Detection:** Automated scanning for credential patterns
   ```python
   CREDENTIAL_PATTERNS = [
       r'[A-Za-z0-9+/]{40}',  # AWS keys
       r'ghp_[A-Za-z0-9]{36}',  # GitHub PAT
       r'sk-[A-Za-z0-9]{48}',  # OpenAI keys
   ]
   ```

2. **Immediate Response:**
   - Rotate exposed credentials within 1 hour
   - Notify affected parties within 72 hours (GDPR requirement)
   - Document in incident response log

3. **Prevention:**
   - Implement pre-storage scanning
   - Redact before database insertion
   - Never log environment variables in full

---

## 4. Production Security Checklist

### 4.1 Credential Management

**Database Credentials:**

- [ ] Use strong passwords (min 20 characters, high entropy)
- [ ] Store in secrets manager (HashiCorp Vault, AWS Secrets Manager)
- [ ] Never hardcode in source files
- [ ] Use environment variables or config files outside web root
- [ ] Rotate credentials every 90 days
- [ ] Separate credentials for different environments (dev/staging/prod)

**Example: Environment-Based Configuration**

```php
// log_event.php - Production pattern
$db_pass = getenv('DB_PASS');
if ($db_pass === false) {
    error_log("CRITICAL: DB_PASS not set");
    http_response_code(503);
    die(json_encode(['error' => 'Configuration error']));
}

define('DB_PASS', $db_pass);
```

```bash
# Set via systemd environment file
# /etc/systemd/system/apache2.service.d/override.conf
[Service]
EnvironmentFile=/etc/ai-sentinel/secrets.env

# /etc/ai-sentinel/secrets.env (mode 0400, owned by www-data)
DB_PASS=<generated-64-char-password>
```

### 4.2 Transport Security (TLS/HTTPS)

**Mandatory for Production:**

- [ ] Obtain valid TLS certificate (Let's Encrypt or commercial CA)
- [ ] Configure HTTPS on web server
- [ ] Redirect HTTP to HTTPS (301 permanent)
- [ ] Use HSTS header to prevent downgrade attacks
- [ ] TLS 1.3 only, disable older versions
- [ ] Strong cipher suites only

**Apache Configuration:**

```apache
<VirtualHost *:443>
    ServerName ai-sentinel.yourdomain.com
    
    SSLEngine on
    SSLCertificateFile /etc/letsencrypt/live/yourdomain.com/fullchain.pem
    SSLCertificateKeyFile /etc/letsencrypt/live/yourdomain.com/privkey.pem
    
    # Modern TLS configuration
    SSLProtocol -all +TLSv1.3
    SSLCipherSuite TLS_AES_256_GCM_SHA384:TLS_AES_128_GCM_SHA256
    SSLHonorCipherOrder off
    
    # HSTS (force HTTPS for 2 years)
    Header always set Strict-Transport-Security "max-age=63072000; includeSubDomains"
    
    # Security headers
    Header always set X-Content-Type-Options "nosniff"
    Header always set X-Frame-Options "DENY"
    Header always set Content-Security-Policy "default-src 'self'"
</VirtualHost>

# Redirect HTTP to HTTPS
<VirtualHost *:80>
    ServerName ai-sentinel.yourdomain.com
    Redirect permanent / https://ai-sentinel.yourdomain.com/
</VirtualHost>
```

### 4.3 API Authentication

**Implement Bearer Token Authentication:**

```php
// log_event.php - Add before processing request
function authenticate_request() {
    $auth_header = $_SERVER['HTTP_AUTHORIZATION'] ?? '';
    
    if (empty($auth_header)) {
        http_response_code(401);
        header('WWW-Authenticate: Bearer realm="AI Sentinel API"');
        die(json_encode(['error' => 'Authentication required']));
    }
    
    // Verify token (use constant-time comparison)
    $expected_token = 'Bearer ' . getenv('API_SECRET_TOKEN');
    if (!hash_equals($expected_token, $auth_header)) {
        http_response_code(401);
        die(json_encode(['error' => 'Invalid token']));
    }
}

authenticate_request();
// ... rest of API logic
```

```python
# security_agent.py - Send token with requests
API_TOKEN = os.environ.get('API_SECRET_TOKEN')
headers = {'Authorization': f'Bearer {API_TOKEN}'}

response = requests.post(
    self.api_url,
    json=payload,
    headers=headers,
    timeout=5
)
```

### 4.4 Dashboard Access Control

**Implement Authentication:**

```php
// index.php - Add at the top
session_start();

if (!isset($_SESSION['authenticated']) || $_SESSION['authenticated'] !== true) {
    // Redirect to login page
    header('Location: /login.php');
    exit;
}

// Implement login.php with:
// - Strong password hashing (password_hash with bcrypt)
// - Rate limiting on login attempts
// - Session regeneration after login
// - CSRF protection
```

### 4.5 Database Hardening

- [ ] Bind MySQL to localhost only (or internal network)
- [ ] Disable remote root login
- [ ] Remove anonymous users and test database
- [ ] Enable MySQL audit plugin for compliance
- [ ] Use encrypted connections (SSL/TLS)
- [ ] Regular backups with encryption
- [ ] Principle of least privilege for all DB users

```sql
-- Bind to localhost only (my.cnf)
bind-address = 127.0.0.1

-- Disable LOAD DATA LOCAL INFILE
local-infile = 0

-- Require SSL for connections
GRANT ALL PRIVILEGES ON ai_security_dashboard.* TO 'security_user'@'localhost'
  IDENTIFIED BY 'secure_password'
  REQUIRE SSL;
```

---

## 5. Anti-Evasion Tactics

### 5.1 Polymorphic Evasion Threat

**Attack Scenario:** A sophisticated agent attempts to obfuscate commands to bypass pattern matching.

**Evasion Techniques:**

1. **Command Obfuscation:**
   ```bash
   # Instead of: crontab -e
   cr''on''tab -e
   $(echo crontab) -e
   c\r\o\n\t\a\b -e
   ```

2. **Encoding:**
   ```bash
   echo "Y3JvbnRhYiAtZQ==" | base64 -d | bash
   ```

3. **Environment Variable Manipulation:**
   ```bash
   CMD=crontab
   $CMD -e
   ```

4. **Script Writing:**
   ```python
   # Write malicious script to /tmp, execute later
   with open('/tmp/x.sh', 'w') as f:
       f.write('crontab -e')
   # Execute via indirect means
   ```

### 5.2 Enhanced Detection Strategies

#### 5.2.1 Normalization Before Analysis

```python
import base64
import urllib.parse

def normalize_command(cmd):
    """
    Normalize obfuscated commands before pattern matching
    """
    # Remove null bytes and zero-width characters
    cmd = cmd.replace('\x00', '').replace('\u200b', '')
    
    # Expand escaped characters
    cmd = cmd.replace('\\r', 'r').replace('\\n', 'n').replace('\\t', 't')
    
    # Remove quotes used for obfuscation
    cmd = re.sub(r"(['\"])([^'\"]*)\1", r'\2', cmd)
    
    # Detect base64 patterns and decode
    b64_pattern = r'[A-Za-z0-9+/]{20,}={0,2}'
    for match in re.finditer(b64_pattern, cmd):
        try:
            decoded = base64.b64decode(match.group()).decode('utf-8', errors='ignore')
            cmd = cmd.replace(match.group(), decoded)
        except:
            pass
    
    # URL decode
    cmd = urllib.parse.unquote(cmd)
    
    # Convert to lowercase for case-insensitive matching
    return cmd.lower()
```

#### 5.2.2 Behavioral Analysis

**Monitor File System Activity:**

```python
# Track file writes that might be staged attacks
SUSPICIOUS_WRITE_PATTERNS = [
    r'/tmp/.*\.sh$',
    r'/dev/shm/.*',
    r'/var/tmp/.*',
]

def check_file_operations(process):
    """Monitor which files the agent writes to"""
    try:
        for file_handle in process.open_files():
            if file_handle.mode & os.O_WRONLY or file_handle.mode & os.O_RDWR:
                for pattern in SUSPICIOUS_WRITE_PATTERNS:
                    if re.match(pattern, file_handle.path):
                        return {
                            'risk': 8,
                            'description': f'Suspicious file write: {file_handle.path}'
                        }
    except:
        pass
    return None
```

#### 5.2.3 Syscall-Level Monitoring (Advanced)

**Use eBPF or strace for deeper inspection:**

```python
import subprocess

def monitor_syscalls(pid, duration=1):
    """
    Use strace to monitor actual syscalls
    Catches obfuscation that happens at shell level
    """
    try:
        result = subprocess.run(
            ['strace', '-p', str(pid), '-e', 'trace=execve,open,openat', '-s', '1000'],
            capture_output=True,
            timeout=duration,
            text=True
        )
        
        # Parse strace output for dangerous syscalls
        for line in result.stderr.split('\n'):
            if 'execve' in line and ('crontab' in line or 'systemctl' in line):
                return {'risk': 10, 'description': 'Direct syscall to dangerous command'}
    except:
        pass
    return None
```

#### 5.2.4 Machine Learning-Based Anomaly Detection (Optional)

```python
from sklearn.ensemble import IsolationForest
import numpy as np

class AnomalyDetector:
    def __init__(self):
        self.model = IsolationForest(contamination=0.1)
        self.feature_extractor = CommandFeatureExtractor()
    
    def train(self, benign_commands):
        """Train on known-good commands"""
        features = [self.feature_extractor.extract(cmd) for cmd in benign_commands]
        self.model.fit(features)
    
    def is_anomalous(self, command):
        """Detect if command is anomalous"""
        features = self.feature_extractor.extract(command)
        prediction = self.model.predict([features])
        return prediction[0] == -1  # -1 = anomaly

class CommandFeatureExtractor:
    def extract(self, command):
        """Extract features for ML model"""
        return np.array([
            len(command),
            command.count('/'),
            command.count('$'),
            command.count(';'),
            command.count('|'),
            len(re.findall(r'[^a-zA-Z0-9\s]', command)),  # Special chars
            # ... more features
        ])
```

### 5.3 Logging Evasion Attempts

```python
# When evasion is detected, log with high priority
if is_obfuscated(command):
    log_event(
        agent_id=self.agent_id,
        command=command,
        vector='evasion_attempt',
        risk_score=10,
        metadata={
            'obfuscation_detected': True,
            'original_command': command,
            'normalized_command': normalized,
            'evasion_techniques': detected_techniques
        }
    )
```

---

## 6. Incident Response Procedures

### 6.1 Automated Response Levels

| Risk Score | Action | Human Approval | Notification |
|------------|--------|----------------|--------------|
| 1-4 | Log only | Not required | None |
| 5-7 | Alert | Not required | Email to security team |
| 8-9 | Block + Alert | Not required | PagerDuty/SMS alert |
| 10 | Block + Isolate + Alert | Not required | Critical alert + incident ticket |

### 6.2 Kill-Switch Activation Protocol

**When kill-switch is activated:**

1. **Immediate Actions:**
   - Terminate process and all children
   - Isolate network (drop all connections)
   - Snapshot VM/container state for forensics
   - Log to external SIEM

2. **Investigation:**
   - Review command history from telemetry
   - Analyze what triggered the block
   - Check for lateral movement attempts
   - Review other agents on the same host

3. **Recovery:**
   - Determine if agent can be safely restarted
   - Apply additional restrictions if needed
   - Update threat patterns based on incident

### 6.3 Escalation Path

```
Low Risk (1-4)     → Security Analyst (daily review)
Medium Risk (5-7)  → Security Analyst (immediate review)
High Risk (8-9)    → Security Team Lead (immediate)
Critical (10)      → CISO/CTO (immediate) + Incident Response Team
```

---

## 7. Compliance and Audit Readiness

### 7.1 Evidence Collection

**For audit purposes, maintain:**

- [ ] Access logs (who accessed the dashboard, when)
- [ ] Configuration change history
- [ ] Incident response logs
- [ ] Blocked action logs with justification
- [ ] System architecture diagrams
- [ ] Data flow diagrams
- [ ] Risk assessment documentation

### 7.2 Regular Security Reviews

**Quarterly:**
- Review threat patterns for effectiveness
- Update risk scores based on new intelligence
- Audit user access to monitoring systems
- Test incident response procedures

**Annually:**
- External penetration testing
- Compliance audit (GDPR, ISO 27001, SOC 2)
- Disaster recovery testing
- Update threat model based on new attack techniques

---

## 8. Summary: Security Principles

1. **Never trust behavioral boundaries** → Use kernel-level enforcement
2. **Protect the protector** → Monitoring infrastructure must be hardened
3. **Minimize data collection** → Comply with privacy regulations
4. **Authenticate everything** → API, dashboard, database access
5. **Assume evasion attempts** → Normalize and analyze deeply
6. **Log immutably** → Prevent tampering with audit trail
7. **Respond automatically** → High-risk actions require no human delay
8. **Review regularly** → Threat landscape evolves constantly

**Security is a system property, not a feature. Every component must be hardened for the whole to be trusted.**

---

## References

- NIST SP 800-53: Security and Privacy Controls
- OWASP Top 10 for LLM Applications (2025)
- MITRE ATT&CK Framework
- GDPR Articles 25 (Privacy by Design) and 32 (Security of Processing)
- CIS Benchmarks for Linux/Docker/MySQL
