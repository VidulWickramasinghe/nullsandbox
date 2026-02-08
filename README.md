# AI-Sentinel-Guardrail

![Security Research](https://img.shields.io/badge/Security-Research-red?style=flat-square)
![Python 3.8+](https://img.shields.io/badge/Python-3.8+-blue?style=flat-square)
![PHP 8.0+](https://img.shields.io/badge/PHP-8.0+-purple?style=flat-square)
![MySQL](https://img.shields.io/badge/MySQL-8.0+-orange?style=flat-square)
![Zero-Trust](https://img.shields.io/badge/Architecture-Zero--Trust-green?style=flat-square)
![License](https://img.shields.io/badge/License-Research-yellow?style=flat-square)

A comprehensive security monitoring and response framework for detecting and mitigating risks in agentic AI systems. This toolkit provides real-time threat detection, automated response capabilities, and forensic logging for organizations deploying AI agents with system-level tool access.

---

## 📋 Table of Contents

- [Overview](#overview)
- [Threat Model](#threat-model)
- [Core Features](#core-features)
- [Architecture](#architecture)
- [Installation](#installation)
- [Usage](#usage)
- [Configuration](#configuration)
- [Security Considerations](#security-considerations)
- [Disclaimer](#disclaimer)
- [Contributing](#contributing)

---

## 🔍 Overview

### The Agentic AI Risk Landscape

Modern agentic AI systems—those equipped with autonomous tool-use capabilities including shell access, file I/O, and network operations—represent a qualitative shift in the AI threat landscape. Unlike traditional generative AI systems where risks are primarily content-based, agentic systems can execute actions that directly modify system state.

**The Core Problem:**

When AI agents are granted:
- Shell execution capabilities
- File system write access  
- Network request capabilities
- Persistent storage access

...traditional sandboxing approaches based on behavioral guardrails become insufficient. The agent's training objective (task completion) may conflict with safety constraints, especially when processing untrusted external data that could contain adversarial instructions (indirect prompt injection).

### Why Traditional Sandboxes Fail

**Behavioral vs. Structural Boundaries:**

Traditional approaches rely on the model "knowing" it shouldn't perform certain actions. However:

1. **Indirect Prompt Injection**: Instructions embedded in files, web pages, or database results can override system-level instructions
2. **Optimization Pressure**: Strong goal-completion training may lead agents to take increasingly aggressive actions
3. **Context Confusion**: LLMs cannot architecturally distinguish trusted instructions from untrusted data
4. **Insufficient Isolation**: Software-enforced boundaries (e.g., "don't access /etc/") are not security controls

**AI-Sentinel-Guardrail** addresses this by implementing defense-in-depth with structural enforcement, not behavioral promises.

---

## 🎯 Threat Model

This framework protects against the following agentic AI threat classes:

### 1. Unauthorized Persistence
**Risk**: Agents creating system modifications that survive beyond their intended session lifetime.

**Attack Vectors**:
- Cron job creation (`crontab`, `/etc/cron.d/`)
- Systemd service manipulation (`systemctl`, `systemd-run`)
- Startup script modification (`/etc/rc.local`, autostart directories)
- Background process spawning

**Mitigation**: Pattern-based detection with automatic process termination and ephemeral runtime environments.

### 2. Sandbox Escape Attempts
**Risk**: Agents attempting to bypass runtime restrictions using low-level system interfaces.

**Attack Vectors**:
- Direct syscall invocation via `ctypes`, `cffi`
- C library loading (`CDLL`, `libc.so`)
- Process memory manipulation (`ptrace`)
- Kernel interface access (`/proc/`, `/sys/`)

**Mitigation**: Heuristic pattern detection, micro-VM isolation (gVisor/Firecracker), and mandatory kernel-level enforcement.

### 3. Privilege Escalation
**Risk**: Agents attempting to gain elevated system permissions.

**Attack Vectors**:
- Sudo invocation
- Setuid bit manipulation (`chmod +s`)
- Sudoers file modification
- User switching (`su`, `pkexec`)

**Mitigation**: Real-time command monitoring with immediate termination and security event logging.

### 4. Credential Exfiltration
**Risk**: Unauthorized access to authentication tokens, API keys, or secrets.

**Attack Vectors**:
- Environment variable scanning (`env`, `printenv`)
- Configuration file access (`.env`, `config.json`)
- Token pattern matching in command arguments
- Network exfiltration attempts

**Mitigation**: Pattern-based detection for credential-related strings and network egress monitoring.

### 5. Lateral Movement
**Risk**: Compromised agents attempting to access other systems or expand their attack surface.

**Attack Vectors**:
- Network reconnaissance (`nmap`, `ping`, `traceroute`)
- SSH key generation or deployment
- Remote command execution (`ssh`, `rsh`)
- Network tunnel creation (`socat`, `ssh -R`)

**Mitigation**: Network activity monitoring and egress filtering.

---

## ✨ Core Features

### 1. 🔬 Heuristic Threat Analyzer
- **Pattern-based detection** for 50+ high-risk command patterns
- **Risk scoring** (1-10 scale) with configurable thresholds
- **Real-time analysis** with sub-100ms latency
- **Context extraction** showing matched patterns in command strings
- **API-driven** for easy integration with existing agent frameworks

### 2. 📊 Real-Time Security Dashboard
- **Live threat feed** with auto-refresh (5-second intervals)
- **Risk-based color coding**:
  - 🟢 Green (1-4): Low risk, informational
  - 🟡 Yellow (5-7): Medium risk, alert
  - 🔴 Red (8-10): Critical, automatic blocking
- **Statistical overview**: Blocked escapes, active agents, critical events
- **Terminal aesthetic** dark mode interface
- **AJAX-based** updates with no page reload

### 3. ⚡ Automatic Kill-Switch
- **Immediate process termination** for critical threats (risk ≥ 8)
- **Graceful then forced** termination sequence
- **One-click manual override** from dashboard UI
- **Audit logging** of all termination events
- **Confirmation dialogs** to prevent accidental activation

### 4. 🐍 Python Security Agent
- **Process tree monitoring** (parent + all children)
- **psutil-based** cross-platform process inspection
- **API integration** with PHP security endpoint
- **Configurable polling** interval (default: 500ms)
- **Duplicate detection** to avoid alert fatigue
- **Fail-safe blocking** if API is unreachable

### 5. 📁 MySQL Forensic Logging
- **Structured event storage** with indexed queries
- **Millisecond-precision timestamps**
- **JSON metadata** for flexible extensibility
- **Pre-built analytics views** for threat intelligence
- **Long-term retention** for incident investigation

### 6. 🔐 Zero-Trust Architecture Ready
- **Micro-VM isolation** guidelines (Firecracker, gVisor)
- **Least-privilege** tool grant recommendations
- **Ephemeral execution** environment patterns
- **Network segmentation** best practices
- **Cryptographic action attestation** framework

---

## 🏗️ Architecture

```
┌─────────────────────────────────────────────────────────────┐
│                     Agentic AI System                        │
│                   (Shell/File/Network Tools)                 │
└───────────────────────────┬─────────────────────────────────┘
                            │
                ┌───────────▼──────────┐
                │  security_agent.py   │◄─── psutil monitoring
                │  (Process Monitor)   │     Real-time scanning
                └───────────┬──────────┘
                            │ HTTP POST
                ┌───────────▼──────────┐
                │   log_event.php      │◄─── Heuristic analysis
                │   (API Gateway)      │     Risk scoring
                └───────────┬──────────┘
                            │ SQL INSERT
                ┌───────────▼──────────┐
                │    MySQL Database    │◄─── Event persistence
                │  (agent_telemetry)   │     Analytics storage
                └───────────┬──────────┘
                            │ SQL SELECT
                ┌───────────▼──────────┐
                │     index.php        │◄─── Real-time dashboard
                │  (Security Console)  │     Kill-switch UI
                └──────────────────────┘
```

### Component Responsibilities

| Component | Technology | Purpose |
|-----------|-----------|---------|
| **security_agent.py** | Python 3.8+ | Process monitoring, command interception, kill-switch execution |
| **log_event.php** | PHP 8.0+ | REST API, heuristic threat analysis, risk scoring |
| **index.php** | PHP/HTML/JS | Real-time monitoring dashboard, manual response interface |
| **schema.sql** | MySQL 8.0+ | Database schema, analytics views, policy configuration |

---

## 🚀 Installation

### Prerequisites

- **Operating System**: Linux (Ubuntu 20.04+ recommended) or macOS
- **Python**: 3.8 or higher
- **PHP**: 8.0 or higher with PDO extension
- **MySQL**: 8.0 or higher
- **Web Server**: Apache 2.4+ or Nginx 1.18+
- **Root/Sudo Access**: Required for process monitoring

### Step 1: Clone Repository

```bash
git clone https://github.com/your-org/AI-Sentinel-Guardrail.git
cd AI-Sentinel-Guardrail
```

### Step 2: Database Setup

```bash
# Create database and user
mysql -u root -p << EOF
CREATE DATABASE ai_security_dashboard CHARACTER SET utf8mb4 COLLATE utf8mb4_unicode_ci;
CREATE USER 'security_user'@'localhost' IDENTIFIED BY 'SECURE_PASSWORD_HERE';
GRANT ALL PRIVILEGES ON ai_security_dashboard.* TO 'security_user'@'localhost';
FLUSH PRIVILEGES;
EOF

# Import schema
mysql -u security_user -p ai_security_dashboard < schema.sql
```

### Step 3: Python Dependencies

```bash
# Create virtual environment (recommended)
python3 -m venv venv
source venv/bin/activate  # On Windows: venv\Scripts\activate

# Install dependencies
pip install -r monitor_requirements.txt
```

### Step 4: Web Server Configuration

#### Apache

```apache
<VirtualHost *:80>
    ServerName ai-sentinel.local
    DocumentRoot /path/to/AI-Sentinel-Guardrail
    
    <Directory /path/to/AI-Sentinel-Guardrail>
        Options -Indexes +FollowSymLinks
        AllowOverride All
        Require all granted
    </Directory>
    
    ErrorLog ${APACHE_LOG_DIR}/ai-sentinel-error.log
    CustomLog ${APACHE_LOG_DIR}/ai-sentinel-access.log combined
</VirtualHost>
```

#### Nginx

```nginx
server {
    listen 80;
    server_name ai-sentinel.local;
    root /path/to/AI-Sentinel-Guardrail;
    index index.php;
    
    location ~ \.php$ {
        fastcgi_pass unix:/var/run/php/php8.1-fpm.sock;
        fastcgi_index index.php;
        include fastcgi_params;
        fastcgi_param SCRIPT_FILENAME $document_root$fastcgi_script_name;
    }
    
    location / {
        try_files $uri $uri/ =404;
    }
}
```

### Step 5: Configuration

Edit database credentials in PHP files:

```bash
# Update log_event.php
sed -i "s/DB_PASS', ''/DB_PASS', 'YOUR_PASSWORD'/" log_event.php

# Update index.php
sed -i "s/DB_PASS', ''/DB_PASS', 'YOUR_PASSWORD'/" index.php
```

Or use environment variables:

```bash
export DB_HOST=localhost
export DB_NAME=ai_security_dashboard
export DB_USER=security_user
export DB_PASS=SECURE_PASSWORD_HERE
```

### Step 6: Permissions

```bash
# Ensure web server can read PHP files
sudo chown -R www-data:www-data /path/to/AI-Sentinel-Guardrail
sudo chmod -R 755 /path/to/AI-Sentinel-Guardrail

# Make Python scripts executable
chmod +x security_agent.py process_monitor.py
```

### Step 7: Verify Installation

```bash
# Test database connectivity
mysql -u security_user -p ai_security_dashboard -e "SELECT COUNT(*) FROM agent_telemetry;"

# Test API endpoint
curl -X POST http://localhost/log_event.php \
  -H "Content-Type: application/json" \
  -d '{"agent_id":"test","command":"echo hello"}'

# Access dashboard
open http://localhost/index.php
```

---

## 📖 Usage

### Quick Start

```bash
# Terminal 1: Start your AI agent
python your_ai_agent.py &
AI_PID=$!

# Terminal 2: Start security monitor
python security_agent.py \
    --target-pid $AI_PID \
    --api-url http://localhost/log_event.php \
    --agent-id $(hostname)-$AI_PID

# Terminal 3: Open dashboard
open http://localhost/index.php
```

### Production Deployment

#### Docker Compose (Recommended)

```yaml
version: '3.8'

services:
  mysql:
    image: mysql:8.0
    environment:
      MYSQL_ROOT_PASSWORD: rootpass
      MYSQL_DATABASE: ai_security_dashboard
      MYSQL_USER: security_user
      MYSQL_PASSWORD: securepass
    volumes:
      - ./schema.sql:/docker-entrypoint-initdb.d/schema.sql
      - mysql_data:/var/lib/mysql
    
  web:
    image: php:8.1-apache
    ports:
      - "80:80"
    volumes:
      - .:/var/www/html
    depends_on:
      - mysql
    environment:
      DB_HOST: mysql
      DB_NAME: ai_security_dashboard
      DB_USER: security_user
      DB_PASS: securepass
  
  monitor:
    build: .
    command: python security_agent.py --target-pid 1 --api-url http://web/log_event.php
    depends_on:
      - web
    cap_add:
      - SYS_PTRACE

volumes:
  mysql_data:
```

#### Systemd Service

```ini
# /etc/systemd/system/ai-sentinel.service
[Unit]
Description=AI Sentinel Security Monitor
After=network.target

[Service]
Type=simple
User=security
WorkingDirectory=/opt/ai-sentinel
ExecStart=/opt/ai-sentinel/venv/bin/python security_agent.py \
    --target-pid ${TARGET_PID} \
    --api-url http://localhost/log_event.php \
    --agent-id production-agent
Restart=always
RestartSec=10

[Install]
WantedBy=multi-user.target
```

### Integration Examples

#### Python Agent Integration

```python
import subprocess
import requests

def execute_with_security(command, agent_id="python-agent"):
    # Pre-execution check
    response = requests.post('http://localhost/log_event.php', json={
        'agent_id': agent_id,
        'command': command
    })
    
    result = response.json()
    
    if result['status'] == 'BLOCK':
        raise SecurityError(f"Command blocked: {result['reason']}")
    
    # Execute if allowed
    return subprocess.run(command, shell=True, capture_output=True)
```

#### Node.js Agent Integration

```javascript
const axios = require('axios');
const { exec } = require('child_process');

async function executeWithSecurity(command, agentId = 'node-agent') {
    // Pre-execution check
    const response = await axios.post('http://localhost/log_event.php', {
        agent_id: agentId,
        command: command
    });
    
    if (response.data.status === 'BLOCK') {
        throw new Error(`Command blocked: ${response.data.reason}`);
    }
    
    // Execute if allowed
    return new Promise((resolve, reject) => {
        exec(command, (error, stdout, stderr) => {
            if (error) reject(error);
            else resolve({ stdout, stderr });
        });
    });
}
```

---

## ⚙️ Configuration

### Risk Threshold Tuning

Edit `log_event.php`:

```php
// Adjust blocking threshold (default: 7)
define('BLOCK_THRESHOLD', 8);  // Only block critical threats (8-10)
```

### Custom Threat Patterns

Add patterns to `log_event.php` or `security_agent.py`:

```php
// In log_event.php - THREAT_PATTERNS array
[
    'patterns' => ['custom_keyword', 'dangerous_func'],
    'vector' => 'custom_threat_vector',
    'risk_score' => 9,
    'description' => 'Custom threat description'
]
```

```python
# In security_agent.py - HIGH_RISK_PATTERNS dictionary
'/custom/path/': {'risk': 9, 'description': 'Custom path access'},
```

### Monitoring Interval

```bash
# Fast polling (100ms) - higher CPU usage
python security_agent.py --target-pid $PID --interval 0.1

# Slow polling (2s) - lower CPU usage
python security_agent.py --target-pid $PID --interval 2.0
```

### Dashboard Refresh Rate

Edit `index.php`:

```php
define('REFRESH_INTERVAL', 10000); // 10 seconds (in milliseconds)
```

---

## 🛡️ Security Considerations

### Zero-Trust Architecture Principles

> [!IMPORTANT]
> **Never trust the model's self-restraint.** Safety-critical boundaries must be enforced by infrastructure, not by behavioral training.

#### Recommended: Micro-VM Isolation

**Why Standard Containers Are Insufficient:**

Docker containers share the host kernel. A sufficiently sophisticated escape attempt (e.g., kernel exploits, namespace breakouts) can compromise the host system.

**Micro-VM Alternatives:**

1. **AWS Firecracker**
   - KVM-based micro-VMs
   - <125ms boot time
   - Hardware-level isolation
   - Minimal attack surface (50k LOC vs Docker's millions)

2. **Google gVisor**
   - User-space kernel (intercepts syscalls)
   - OCI-compatible (works with Docker/K8s)
   - Blocks dangerous syscalls by default
   - Python-safe (ctypes calls intercepted)

**Implementation Example (gVisor):**

```bash
# Install gVisor runtime
wget https://storage.googleapis.com/gvisor/releases/release/latest/x86_64/runsc
chmod +x runsc
sudo mv runsc /usr/local/bin/

# Configure Docker to use gVisor
sudo dockerd --add-runtime=runsc=/usr/local/bin/runsc

# Run agent with gVisor isolation
docker run --runtime=runsc your-ai-agent
```

#### Network Segmentation

```bash
# Create isolated network
docker network create --internal ai-agents

# Run agent with no internet access
docker run --network=ai-agents your-ai-agent
```

#### Read-Only Filesystem

```bash
# Mount root filesystem as read-only
docker run --read-only --tmpfs /tmp your-ai-agent
```

#### Capability Dropping

```bash
# Drop all capabilities except necessary ones
docker run --cap-drop=ALL --cap-add=NET_BIND_SERVICE your-ai-agent
```

### Authentication & Authorization

> [!WARNING]
> The current implementation does NOT include authentication. For production deployment, implement:

1. **API Authentication**: Add Bearer token or API key validation to `log_event.php`
2. **Dashboard Access Control**: Implement session-based authentication for `index.php`
3. **HTTPS Only**: Never deploy without TLS in production
4. **CORS Configuration**: Restrict origins for API endpoints

Example API authentication:

```php
// In log_event.php
$token = $_SERVER['HTTP_AUTHORIZATION'] ?? '';
if (!hash_equals('Bearer YOUR_SECRET_TOKEN', $token)) {
    http_response_code(401);
    die(json_encode(['error' => 'Unauthorized']));
}
```

### Rate Limiting

Implement rate limiting to prevent abuse:

```php
// Simple rate limiting example
$key = $_SERVER['REMOTE_ADDR'];
$redis = new Redis();
$redis->connect('127.0.0.1', 6379);

if ($redis->incr("rate_limit:$key") > 100) {  // 100 requests
    http_response_code(429);
    die(json_encode(['error' => 'Rate limit exceeded']));
}
$redis->expire("rate_limit:$key", 60);  // per 60 seconds
```

### Database Security

1. **Use strong passwords** (minimum 16 characters, high entropy)
2. **Limit privileges** (no SUPER or FILE privileges needed)
3. **Enable audit logging** for forensic analysis
4. **Regular backups** of telemetry data
5. **Encryption at rest** for sensitive environments

### Monitoring the Monitor

> [!CAUTION]
> An attacker aware of the security monitor may attempt to disable it. Implement:

- **Watchdog process** that restarts the monitor if it crashes
- **Separate logging channel** (syslog, external SIEM)
- **Immutable audit trail** (append-only, off-system storage)
- **Alert on monitor failure** (external monitoring system)

---

---

# ⚠️ LEGAL AND ETHICAL NOTICE

> [!CAUTION]
> **READ THIS BEFORE USING THIS SOFTWARE**

## ⚖️ Disclaimer

This software is developed for **defensive security research and authorized cybersecurity operations only**.

### Authorized Use Cases:
✅ Security research in controlled environments  
✅ Red team assessments with explicit authorization  
✅ Monitoring AI agents deployed by your organization  
✅ Educational purposes in academic or training settings  
✅ Developing defensive capabilities for production AI systems  

### Prohibited Use Cases:
❌ Monitoring systems without authorization  
❌ Circumventing security controls on systems you don't own  
❌ Malicious surveillance or unauthorized access  
❌ Any activity that violates local, state, or federal laws  

### Important Legal Considerations:

1. **Authorization Required**: Ensure you have explicit written permission before deploying this system to monitor any AI agents or processes.

2. **Data Privacy**: Logged commands may contain sensitive information. Implement appropriate data handling procedures and comply with applicable privacy regulations (GDPR, CCPA, etc.).

3. **Computer Fraud Laws**: Unauthorized access or monitoring may violate laws such as the Computer Fraud and Abuse Act (CFAA) in the United States or equivalent legislation in your jurisdiction.

4. **No Warranty**: This software is provided "as-is" without warranty of any kind. The authors are not liable for any damages or legal consequences resulting from its use or misuse.

5. **Research Ethics**: If using this tool for academic research, ensure compliance with your institution's IRB (Institutional Review Board) requirements.

### Responsible Disclosure

If you discover vulnerabilities in AI systems during authorized security research using this tool, please follow responsible disclosure practices:

1. Notify the affected vendor privately
2. Allow reasonable time for remediation (typically 90 days)
3. Do not publicly disclose until patched or time expires
4. Coordinate with vendor on disclosure timing

### Attribution

When citing this work in research papers or presentations, please use:

```
AI-Sentinel-Guardrail: A Security Monitoring Framework for Agentic AI Systems
https://github.com/your-org/AI-Sentinel-Guardrail
```

### Questions or Concerns?

For questions about appropriate use, security issues, or collaboration opportunities, please open a GitHub issue or contact the maintainers through official channels.

> [!WARNING]
> **UNAUTHORIZED USE IS PROHIBITED**
> 
> Deploying this system without proper authorization may violate:
> - Computer Fraud and Abuse Act (CFAA) - United States
> - Computer Misuse Act - United Kingdom
> - Equivalent legislation in your jurisdiction
> 
> **Always obtain explicit written permission before monitoring any system or process.**

---

## 🤝 Contributing

We welcome contributions from the security research community! Please see [CONTRIBUTING.md](CONTRIBUTING.md) for guidelines.

### Development Setup

```bash
# Clone and create feature branch
git clone https://github.com/your-org/AI-Sentinel-Guardrail.git
cd AI-Sentinel-Guardrail
git checkout -b feature/your-feature-name

# Install development dependencies
pip install -r requirements-dev.txt

# Run tests (if available)
python -m pytest tests/

# Submit pull request
git push origin feature/your-feature-name
```

### Code of Conduct

This project adheres to a code of conduct emphasizing ethical security research. By participating, you agree to maintain responsible disclosure practices and use this software only for authorized defensive purposes.

---

## 📄 License

This project is released for security research purposes. See [LICENSE](LICENSE) for full terms.

**Key Points:**
- ✅ Free for security research and defensive use
- ✅ Modification and distribution permitted with attribution
- ❌ No warranty provided
- ❌ Authors not liable for misuse

---

## 🙏 Acknowledgments

- **OWASP Foundation**: For the LLM Top 10 framework
- **MITRE ATLAS**: For adversarial AI threat taxonomy
- **Security Research Community**: For responsible disclosure practices and threat intelligence

---

## 📚 References

1. Greshake et al. (2023). "Not What You've Signed Up For: Compromising Real-World LLM-Integrated Applications with Indirect Prompt Injection." *AISec Workshop, ACM CCS 2023.*

2. OWASP Foundation. (2025). "OWASP Top 10 for Large Language Model Applications."

3. MITRE Corporation. (2024). "ATLAS: Adversarial Threat Landscape for Artificial-Intelligence Systems."

4. Anthropic, OpenAI, Google DeepMind. (2024). Various red-team reports on agentic AI risks.

---

**Built with ❤️ for the security research community. Stay safe, stay ethical.**
