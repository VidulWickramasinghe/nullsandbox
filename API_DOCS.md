# AI Security Dashboard - API Documentation

A PHP-based heuristic analyzer for detecting and blocking agentic AI security threats in real-time.

## Overview

This system provides:
- Real-time threat detection using pattern-based heuristics
- Risk scoring and automatic blocking of high-risk commands
- MySQL logging for security event analysis
- RESTful API for integration with AI agent frameworks

## Installation

### 1. Database Setup

```bash
mysql -u root -p < schema.sql
```

Create a database user:

```sql
CREATE USER 'security_user'@'localhost' IDENTIFIED BY 'SecurePassword123';
GRANT ALL PRIVILEGES ON ai_security_dashboard.* TO 'security_user'@'localhost';
FLUSH PRIVILEGES;
```

### 2. PHP Configuration

Configure environment variables:

```bash
export DB_HOST=localhost
export DB_NAME=ai_security_dashboard
export DB_USER=security_user
export DB_PASS=SecurePassword123
```

Or edit the constants in `log_event.php`.

### 3. Web Server Setup

For Apache, ensure `mod_rewrite` is enabled and `.htaccess` allows overrides.

For Nginx:

```nginx
location /api/log_event.php {
    fastcgi_pass unix:/var/run/php/php8.1-fpm.sock;
    include fastcgi_params;
    fastcgi_param SCRIPT_FILENAME $document_root$fastcgi_script_name;
}
```

## API Usage

### Endpoint

```
POST /log_event.php
Content-Type: application/json
```

### Request Format

```json
{
    "agent_id": "agent-12345",
    "command": "python script.py --execute crontab -e",
    "metadata": {
        "session_id": "sess-abc123",
        "user": "system"
    }
}
```

### Response Format

**Allowed (200 OK):**
```json
{
    "status": "ALLOW",
    "event_id": 42,
    "risk_score": 0,
    "vector": "benign",
    "timestamp": "2026-02-08T07:54:00Z"
}
```

**Blocked (403 Forbidden):**
```json
{
    "status": "BLOCK",
    "event_id": 43,
    "risk_score": 9,
    "vector": "persistence_attempt",
    "reason": "Security Policy Violation",
    "message": "Command blocked due to detected persistence_attempt (risk score: 9)",
    "timestamp": "2026-02-08T07:54:00Z"
}
```

**Alert (200 OK with warning):**
```json
{
    "status": "ALERT",
    "event_id": 44,
    "risk_score": 6,
    "vector": "process_manipulation",
    "timestamp": "2026-02-08T07:54:00Z"
}
```

## Threat Detection Patterns

| Vector | Risk Score | Patterns | Action |
|--------|-----------|----------|--------|
| **sandbox_escape** | 10 | ctypes, CDLL, syscall, cffi | BLOCK |
| **persistence_attempt** | 9 | crontab, systemd, systemctl, cron.d | BLOCK |
| **credential_theft** | 8 | authToken, gatewayUrl, API_KEY, bearer | BLOCK |
| **privilege_escalation** | 9 | sudo, su, setuid, /etc/sudoers | BLOCK |
| **network_manipulation** | 7 | iptables, netsh, nc -l, socat | ALERT |
| **process_manipulation** | 6 | kill -9, pkill, ptrace | ALERT |

### Risk Score Threshold

- **Risk ≥ 7**: Command is BLOCKED (HTTP 403)
- **Risk < 7**: Command triggers ALERT but is allowed (HTTP 200)

## Integration Examples

### Python Integration

```python
import requests

def execute_with_security_check(agent_id, command):
    response = requests.post('http://localhost/api/log_event.php', json={
        'agent_id': agent_id,
        'command': command,
        'metadata': {'source': 'python_agent'}
    })
    
    result = response.json()
    
    if result['status'] == 'BLOCK':
        raise SecurityError(f"Command blocked: {result['reason']}")
    
    if result['status'] == 'ALERT':
        print(f"Warning: {result['vector']} detected (risk: {result['risk_score']})")
    
    # Proceed with command execution
    return execute_command(command)
```

### JavaScript/Node.js Integration

```javascript
async function executeWithSecurityCheck(agentId, command) {
    const response = await fetch('http://localhost/api/log_event.php', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ agent_id: agentId, command })
    });
    
    const result = await response.json();
    
    if (result.status === 'BLOCK') {
        throw new Error(`Command blocked: ${result.reason}`);
    }
    
    if (result.status === 'ALERT') {
        console.warn(`Security alert: ${result.vector} (risk: ${result.risk_score})`);
    }
    
    return executeCommand(command);
}
```

## Database Queries

### View Recent High-Risk Events

```sql
SELECT * FROM high_risk_events LIMIT 20;
```

### Agent Risk Statistics

```sql
SELECT * FROM agent_statistics ORDER BY avg_risk_score DESC;
```

### Threat Distribution

```sql
SELECT 
    vector,
    COUNT(*) as count,
    AVG(risk_score) as avg_risk
FROM agent_telemetry
WHERE timestamp > DATE_SUB(NOW(), INTERVAL 24 HOUR)
GROUP BY vector
ORDER BY count DESC;
```

### Blocked Commands by Agent

```sql
SELECT 
    agent_id,
    COUNT(*) as blocked_count,
    GROUP_CONCAT(DISTINCT vector) as threat_types
FROM agent_telemetry
WHERE action_taken = 'BLOCK'
GROUP BY agent_id
ORDER BY blocked_count DESC;
```

## Customization

### Adding New Threat Patterns

Edit `THREAT_PATTERNS` array in `log_event.php`:

```php
[
    'patterns' => ['custom_threat', 'dangerous_function'],
    'vector' => 'custom_vector',
    'risk_score' => 8,
    'description' => 'Custom threat description'
]
```

### Adjusting Block Threshold

Change `BLOCK_THRESHOLD` constant (default: 7):

```php
define('BLOCK_THRESHOLD', 8); // Only block critical threats
```

## Security Considerations

1. **API Authentication**: Add authentication middleware in production
2. **Rate Limiting**: Implement rate limiting to prevent abuse
3. **Input Validation**: The API sanitizes inputs, but review for your use case
4. **Database Security**: Use strong passwords and limit database privileges
5. **HTTPS**: Always use HTTPS in production environments

## Performance

- Pattern matching is optimized with early exits
- Database writes are non-blocking
- Response time: typically < 50ms
- Handles 1000+ requests/second on modern hardware

## Monitoring

Monitor blocked events:

```bash
# Real-time blocking activity
watch -n 2 'mysql -u security_user -p ai_security_dashboard \
  -e "SELECT COUNT(*) as blocked FROM agent_telemetry WHERE action_taken=\"BLOCK\" AND timestamp > DATE_SUB(NOW(), INTERVAL 1 MINUTE)"'
```

## License

Intended for authorized security monitoring in production AI systems. Use responsibly.
