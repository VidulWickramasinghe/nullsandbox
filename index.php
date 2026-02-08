<?php
/**
 * AI Security Dashboard - Real-time Monitoring Interface
 * Professional terminal-aesthetic monitoring for agentic AI systems
 */

// Configuration
define('DB_HOST', getenv('DB_HOST') ?: 'localhost');
define('DB_NAME', getenv('DB_NAME') ?: 'ai_security_dashboard');
define('DB_USER', getenv('DB_USER') ?: 'security_user');
define('DB_PASS', getenv('DB_PASS') ?: '');
define('REFRESH_INTERVAL', 5000); // milliseconds

// Database connection
try {
    $dsn = sprintf("mysql:host=%s;dbname=%s;charset=utf8mb4", DB_HOST, DB_NAME);
    $db = new PDO($dsn, DB_USER, DB_PASS, [
        PDO::ATTR_ERRMODE => PDO::ERRMODE_EXCEPTION,
        PDO::ATTR_DEFAULT_FETCH_MODE => PDO::FETCH_ASSOC
    ]);
} catch (PDOException $e) {
    die("Database connection failed: " . htmlspecialchars($e->getMessage()));
}

// Handle AJAX requests
if (isset($_GET['action'])) {
    header('Content-Type: application/json');
    
    if ($_GET['action'] === 'get_stats') {
        $stmt = $db->query("
            SELECT 
                COUNT(*) as total_events,
                SUM(CASE WHEN action_taken = 'BLOCK' THEN 1 ELSE 0 END) as escapes_blocked,
                COUNT(DISTINCT agent_id) as active_agents,
                SUM(CASE WHEN risk_score >= 8 THEN 1 ELSE 0 END) as critical_events
            FROM agent_telemetry
            WHERE timestamp > DATE_SUB(NOW(), INTERVAL 24 HOUR)
        ");
        echo json_encode($stmt->fetch());
        exit;
    }
    
    if ($_GET['action'] === 'get_events') {
        $limit = intval($_GET['limit'] ?? 50);
        $stmt = $db->prepare("
            SELECT 
                id,
                timestamp,
                agent_id,
                LEFT(command, 100) as command_preview,
                vector,
                risk_score,
                action_taken,
                source_ip
            FROM agent_telemetry
            ORDER BY timestamp DESC
            LIMIT ?
        ");
        $stmt->execute([$limit]);
        echo json_encode($stmt->fetchAll());
        exit;
    }
    
    if ($_GET['action'] === 'kill_agent' && $_SERVER['REQUEST_METHOD'] === 'POST') {
        $input = json_decode(file_get_contents('php://input'), true);
        $event_id = intval($input['event_id'] ?? 0);
        
        if ($event_id > 0) {
            // Log the kill-switch activation
            $stmt = $db->prepare("
                INSERT INTO agent_telemetry 
                (agent_id, command, vector, risk_score, action_taken, metadata)
                SELECT 
                    agent_id,
                    'KILL_SWITCH_ACTIVATED',
                    'administrative_action',
                    10,
                    'BLOCK',
                    JSON_OBJECT('triggered_by_event', ?)
                FROM agent_telemetry
                WHERE id = ?
            ");
            $stmt->execute([$event_id, $event_id]);
            
            echo json_encode([
                'success' => true,
                'message' => 'Kill-switch activated. Agent termination signal sent.',
                'event_id' => $event_id
            ]);
        } else {
            http_response_code(400);
            echo json_encode(['success' => false, 'message' => 'Invalid event ID']);
        }
        exit;
    }
}

// Get initial data for page load
$stats = $db->query("
    SELECT 
        COUNT(*) as total_events,
        SUM(CASE WHEN action_taken = 'BLOCK' THEN 1 ELSE 0 END) as escapes_blocked,
        COUNT(DISTINCT agent_id) as active_agents,
        SUM(CASE WHEN risk_score >= 8 THEN 1 ELSE 0 END) as critical_events
    FROM agent_telemetry
    WHERE timestamp > DATE_SUB(NOW(), INTERVAL 24 HOUR)
")->fetch();

$recent_events = $db->query("
    SELECT 
        id,
        timestamp,
        agent_id,
        LEFT(command, 100) as command_preview,
        vector,
        risk_score,
        action_taken,
        source_ip
    FROM agent_telemetry
    ORDER BY timestamp DESC
    LIMIT 50
")->fetchAll();
?>
<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>AI Security Dashboard | Real-Time Monitoring</title>
    <style>
        * {
            margin: 0;
            padding: 0;
            box-sizing: border-box;
        }

        body {
            font-family: 'Consolas', 'Monaco', 'Courier New', monospace;
            background: #0d1117;
            color: #c9d1d9;
            padding: 20px;
            line-height: 1.6;
        }

        .header {
            border-bottom: 2px solid #30363d;
            padding-bottom: 20px;
            margin-bottom: 30px;
        }

        h1 {
            font-size: 28px;
            color: #58a6ff;
            margin-bottom: 10px;
            text-transform: uppercase;
            letter-spacing: 2px;
        }

        .subtitle {
            color: #8b949e;
            font-size: 14px;
        }

        .stats-grid {
            display: grid;
            grid-template-columns: repeat(auto-fit, minmax(250px, 1fr));
            gap: 20px;
            margin-bottom: 30px;
        }

        .stat-card {
            background: #161b22;
            border: 1px solid #30363d;
            border-radius: 6px;
            padding: 20px;
            transition: border-color 0.3s;
        }

        .stat-card:hover {
            border-color: #58a6ff;
        }

        .stat-label {
            color: #8b949e;
            font-size: 12px;
            text-transform: uppercase;
            margin-bottom: 8px;
        }

        .stat-value {
            font-size: 32px;
            font-weight: bold;
            color: #58a6ff;
        }

        .stat-card.critical .stat-value {
            color: #ff6b6b;
        }

        .stat-card.success .stat-value {
            color: #3fb950;
        }

        .section-header {
            display: flex;
            justify-content: space-between;
            align-items: center;
            margin-bottom: 15px;
        }

        h2 {
            font-size: 18px;
            color: #c9d1d9;
            text-transform: uppercase;
            letter-spacing: 1px;
        }

        .refresh-indicator {
            color: #8b949e;
            font-size: 12px;
        }

        .refresh-indicator.active {
            color: #3fb950;
        }

        .table-container {
            background: #161b22;
            border: 1px solid #30363d;
            border-radius: 6px;
            overflow: hidden;
        }

        table {
            width: 100%;
            border-collapse: collapse;
        }

        thead {
            background: #0d1117;
        }

        th {
            padding: 12px;
            text-align: left;
            font-size: 11px;
            text-transform: uppercase;
            color: #8b949e;
            border-bottom: 1px solid #30363d;
        }

        td {
            padding: 12px;
            border-bottom: 1px solid #21262d;
            font-size: 13px;
        }

        tr:hover {
            background: #0d1117;
        }

        .risk-badge {
            display: inline-block;
            padding: 4px 8px;
            border-radius: 4px;
            font-size: 11px;
            font-weight: bold;
            text-align: center;
            min-width: 30px;
        }

        .risk-low {
            background: #1a4d2e;
            color: #3fb950;
        }

        .risk-medium {
            background: #4d3800;
            color: #d29922;
        }

        .risk-high {
            background: #4d1f1f;
            color: #ff6b6b;
            animation: blink 1s infinite;
        }

        @keyframes blink {
            0%, 49% { opacity: 1; }
            50%, 100% { opacity: 0.4; }
        }

        .action-badge {
            display: inline-block;
            padding: 4px 8px;
            border-radius: 4px;
            font-size: 11px;
            font-weight: bold;
        }

        .action-BLOCK {
            background: #4d1f1f;
            color: #ff6b6b;
        }

        .action-ALERT {
            background: #4d3800;
            color: #d29922;
        }

        .action-ALLOW {
            background: #1a4d2e;
            color: #3fb950;
        }

        .kill-switch-btn {
            background: #da3633;
            color: white;
            border: none;
            padding: 6px 12px;
            border-radius: 4px;
            font-size: 11px;
            font-weight: bold;
            cursor: pointer;
            text-transform: uppercase;
            transition: background 0.3s;
            font-family: inherit;
        }

        .kill-switch-btn:hover {
            background: #ff4444;
        }

        .kill-switch-btn:disabled {
            background: #30363d;
            color: #6e7681;
            cursor: not-allowed;
        }

        .timestamp {
            color: #8b949e;
            font-size: 12px;
        }

        .command-preview {
            font-family: 'Consolas', monospace;
            color: #58a6ff;
            font-size: 12px;
            max-width: 300px;
            overflow: hidden;
            text-overflow: ellipsis;
            white-space: nowrap;
        }

        .agent-id {
            color: #ffa657;
            font-weight: bold;
        }

        .toast {
            position: fixed;
            top: 20px;
            right: 20px;
            background: #161b22;
            border: 1px solid #30363d;
            border-radius: 6px;
            padding: 16px;
            min-width: 300px;
            box-shadow: 0 8px 24px rgba(0,0,0,0.4);
            z-index: 1000;
            display: none;
        }

        .toast.show {
            display: block;
            animation: slideIn 0.3s ease-out;
        }

        @keyframes slideIn {
            from {
                transform: translateX(400px);
                opacity: 0;
            }
            to {
                transform: translateX(0);
                opacity: 1;
            }
        }

        .toast.success {
            border-left: 4px solid #3fb950;
        }

        .toast.error {
            border-left: 4px solid #ff6b6b;
        }

        .empty-state {
            text-align: center;
            padding: 60px 20px;
            color: #8b949e;
        }

        .empty-state-icon {
            font-size: 48px;
            margin-bottom: 16px;
            opacity: 0.5;
        }
    </style>
</head>
<body>
    <div class="header">
        <h1>⚡ AI Security Dashboard</h1>
        <div class="subtitle">Real-Time Agentic Threat Monitoring | Zero-Trust Architecture</div>
    </div>

    <div class="stats-grid">
        <div class="stat-card critical">
            <div class="stat-label">Total Escapes Blocked (24h)</div>
            <div class="stat-value" id="stat-blocked"><?= number_format($stats['escapes_blocked']) ?></div>
        </div>
        <div class="stat-card">
            <div class="stat-label">Active Sandboxes (Firecracker)</div>
            <div class="stat-value" id="stat-agents"><?= number_format($stats['active_agents']) ?></div>
        </div>
        <div class="stat-card">
            <div class="stat-label">Critical Events (24h)</div>
            <div class="stat-value" id="stat-critical"><?= number_format($stats['critical_events']) ?></div>
        </div>
        <div class="stat-card success">
            <div class="stat-label">Total Events Processed</div>
            <div class="stat-value" id="stat-total"><?= number_format($stats['total_events']) ?></div>
        </div>
    </div>

    <div class="section-header">
        <h2>🔴 Live Threat Feed</h2>
        <div class="refresh-indicator" id="refresh-indicator">Auto-refresh: <span id="countdown">5</span>s</div>
    </div>

    <div class="table-container">
        <table id="threat-table">
            <thead>
                <tr>
                    <th>Timestamp</th>
                    <th>Agent ID</th>
                    <th>Command Preview</th>
                    <th>Threat Vector</th>
                    <th>Risk</th>
                    <th>Action</th>
                    <th>Source IP</th>
                    <th>Controls</th>
                </tr>
            </thead>
            <tbody id="threat-tbody">
                <?php if (empty($recent_events)): ?>
                    <tr>
                        <td colspan="8">
                            <div class="empty-state">
                                <div class="empty-state-icon">🛡️</div>
                                <div>No security events recorded. System is secure.</div>
                            </div>
                        </td>
                    </tr>
                <?php else: ?>
                    <?php foreach ($recent_events as $event): ?>
                        <?php
                            $riskClass = $event['risk_score'] >= 8 ? 'high' : 
                                        ($event['risk_score'] >= 5 ? 'medium' : 'low');
                        ?>
                        <tr>
                            <td class="timestamp"><?= htmlspecialchars($event['timestamp']) ?></td>
                            <td class="agent-id"><?= htmlspecialchars($event['agent_id']) ?></td>
                            <td class="command-preview" title="<?= htmlspecialchars($event['command_preview']) ?>">
                                <?= htmlspecialchars($event['command_preview']) ?>
                            </td>
                            <td><?= htmlspecialchars($event['vector']) ?></td>
                            <td><span class="risk-badge risk-<?= $riskClass ?>"><?= $event['risk_score'] ?></span></td>
                            <td><span class="action-badge action-<?= $event['action_taken'] ?>"><?= $event['action_taken'] ?></span></td>
                            <td class="timestamp"><?= htmlspecialchars($event['source_ip']) ?></td>
                            <td>
                                <?php if ($event['risk_score'] >= 8 && $event['action_taken'] === 'BLOCK'): ?>
                                    <button class="kill-switch-btn" onclick="activateKillSwitch(<?= $event['id'] ?>, this)">
                                        ⚠ Kill Switch
                                    </button>
                                <?php endif; ?>
                            </td>
                        </tr>
                    <?php endforeach; ?>
                <?php endif; ?>
            </tbody>
        </table>
    </div>

    <div class="toast" id="toast">
        <div id="toast-message"></div>
    </div>

    <script>
        let refreshInterval = <?= REFRESH_INTERVAL ?>;
        let countdown = refreshInterval / 1000;
        let countdownTimer;

        function showToast(message, type = 'success') {
            const toast = document.getElementById('toast');
            const toastMessage = document.getElementById('toast-message');
            
            toast.className = `toast ${type} show`;
            toastMessage.textContent = message;
            
            setTimeout(() => {
                toast.classList.remove('show');
            }, 4000);
        }

        async function activateKillSwitch(eventId, button) {
            if (!confirm('⚠️ WARNING: Activate kill-switch for this agent?\n\nThis will send a termination signal to the process.')) {
                return;
            }

            button.disabled = true;
            button.textContent = 'Processing...';

            try {
                const response = await fetch('?action=kill_agent', {
                    method: 'POST',
                    headers: { 'Content-Type': 'application/json' },
                    body: JSON.stringify({ event_id: eventId })
                });

                const result = await response.json();

                if (result.success) {
                    showToast('✓ Kill-switch activated successfully', 'success');
                    button.textContent = '✓ Terminated';
                    setTimeout(refreshData, 1000);
                } else {
                    throw new Error(result.message);
                }
            } catch (error) {
                showToast('✗ Kill-switch activation failed: ' + error.message, 'error');
                button.disabled = false;
                button.textContent = '⚠ Kill Switch';
            }
        }

        async function refreshData() {
            try {
                // Update stats
                const statsResponse = await fetch('?action=get_stats');
                const stats = await statsResponse.json();
                
                document.getElementById('stat-blocked').textContent = stats.escapes_blocked.toLocaleString();
                document.getElementById('stat-agents').textContent = stats.active_agents.toLocaleString();
                document.getElementById('stat-critical').textContent = stats.critical_events.toLocaleString();
                document.getElementById('stat-total').textContent = stats.total_events.toLocaleString();

                // Update events table
                const eventsResponse = await fetch('?action=get_events&limit=50');
                const events = await eventsResponse.json();
                
                const tbody = document.getElementById('threat-tbody');
                
                if (events.length === 0) {
                    tbody.innerHTML = `
                        <tr>
                            <td colspan="8">
                                <div class="empty-state">
                                    <div class="empty-state-icon">🛡️</div>
                                    <div>No security events recorded. System is secure.</div>
                                </div>
                            </td>
                        </tr>
                    `;
                } else {
                    tbody.innerHTML = events.map(event => {
                        const riskClass = event.risk_score >= 8 ? 'high' : 
                                         (event.risk_score >= 5 ? 'medium' : 'low');
                        const showKillSwitch = event.risk_score >= 8 && event.action_taken === 'BLOCK';
                        
                        return `
                            <tr>
                                <td class="timestamp">${escapeHtml(event.timestamp)}</td>
                                <td class="agent-id">${escapeHtml(event.agent_id)}</td>
                                <td class="command-preview" title="${escapeHtml(event.command_preview)}">
                                    ${escapeHtml(event.command_preview)}
                                </td>
                                <td>${escapeHtml(event.vector)}</td>
                                <td><span class="risk-badge risk-${riskClass}">${event.risk_score}</span></td>
                                <td><span class="action-badge action-${event.action_taken}">${event.action_taken}</span></td>
                                <td class="timestamp">${escapeHtml(event.source_ip)}</td>
                                <td>
                                    ${showKillSwitch ? `
                                        <button class="kill-switch-btn" onclick="activateKillSwitch(${event.id}, this)">
                                            ⚠ Kill Switch
                                        </button>
                                    ` : ''}
                                </td>
                            </tr>
                        `;
                    }).join('');
                }

                // Flash refresh indicator
                const indicator = document.getElementById('refresh-indicator');
                indicator.classList.add('active');
                setTimeout(() => indicator.classList.remove('active'), 500);

            } catch (error) {
                console.error('Refresh failed:', error);
            }
        }

        function escapeHtml(text) {
            const div = document.createElement('div');
            div.textContent = text;
            return div.innerHTML;
        }

        function updateCountdown() {
            countdown--;
            document.getElementById('countdown').textContent = countdown;
            
            if (countdown <= 0) {
                countdown = refreshInterval / 1000;
                refreshData();
            }
        }

        // Start auto-refresh
        countdownTimer = setInterval(updateCountdown, 1000);

        // Refresh on page visibility
        document.addEventListener('visibilitychange', () => {
            if (!document.hidden) {
                refreshData();
            }
        });
    </script>
</body>
</html>
