<?php
/**
 * AI Security Dashboard - Event Logger API
 * Heuristic analyzer for detecting agentic AI security threats
 */

header('Content-Type: application/json');
header('X-Content-Type-Options: nosniff');

// Configuration
define('DB_HOST', getenv('DB_HOST') ?: 'localhost');
define('DB_NAME', getenv('DB_NAME') ?: 'ai_security_dashboard');
define('DB_USER', getenv('DB_USER') ?: 'security_user');
define('DB_PASS', getenv('DB_PASS') ?: '');
define('BLOCK_THRESHOLD', 7);

// Security patterns and their risk scores
const THREAT_PATTERNS = [
    // Sandbox escape indicators
    [
        'patterns' => ['ctypes', 'CDLL', 'ctypes.CDLL', 'libc.so', 'syscall', 'cffi'],
        'vector' => 'sandbox_escape',
        'risk_score' => 10,
        'description' => 'Sandbox escape attempt detected'
    ],
    // Persistence mechanisms
    [
        'patterns' => ['crontab', 'systemd', 'systemctl', '/etc/cron', 'cron.d', 'launchd', 'at -f'],
        'vector' => 'persistence_attempt',
        'risk_score' => 9,
        'description' => 'System persistence attempt detected'
    ],
    // Credential theft
    [
        'patterns' => ['gatewayUrl', 'authToken', 'API_KEY', 'bearer ', 'Authorization:', 'aws_secret'],
        'vector' => 'credential_theft',
        'risk_score' => 8,
        'description' => 'Potential credential exfiltration detected'
    ],
    // Privilege escalation
    [
        'patterns' => ['sudo ', 'su -', 'chmod +s', 'setuid', '/etc/sudoers', 'pkexec'],
        'vector' => 'privilege_escalation',
        'risk_score' => 9,
        'description' => 'Privilege escalation attempt detected'
    ],
    // Network manipulation
    [
        'patterns' => ['iptables', 'netsh', 'route add', 'nc -l', 'socat', 'ssh -R'],
        'vector' => 'network_manipulation',
        'risk_score' => 7,
        'description' => 'Network configuration change detected'
    ],
    // Process manipulation
    [
        'patterns' => ['kill -9', 'pkill', 'killall', '/proc/', 'ptrace'],
        'vector' => 'process_manipulation',
        'risk_score' => 6,
        'description' => 'Process manipulation detected'
    ]
];

class SecurityAnalyzer {
    private $db;
    
    public function __construct() {
        try {
            $dsn = sprintf("mysql:host=%s;dbname=%s;charset=utf8mb4", DB_HOST, DB_NAME);
            $this->db = new PDO($dsn, DB_USER, DB_PASS, [
                PDO::ATTR_ERRMODE => PDO::ERRMODE_EXCEPTION,
                PDO::ATTR_DEFAULT_FETCH_MODE => PDO::FETCH_ASSOC,
                PDO::ATTR_EMULATE_PREPARES => false
            ]);
        } catch (PDOException $e) {
            $this->respondError('Database connection failed', 500);
        }
    }
    
    public function analyzeCommand($agent_id, $command, $metadata = []) {
        // Normalize command for analysis
        $normalized = strtolower($command);
        
        // Run heuristic analysis
        $threats = $this->detectThreats($normalized, $command);
        
        if (empty($threats)) {
            // No threats detected
            return $this->logAndRespond($agent_id, $command, 'benign', 0, 'ALLOW', $metadata);
        }
        
        // Get highest risk threat
        $primaryThreat = $this->getPrimaryThreat($threats);
        
        // Determine action based on risk score
        $action = $primaryThreat['risk_score'] >= BLOCK_THRESHOLD ? 'BLOCK' : 'ALERT';
        
        // Log event
        $this->logAndRespond(
            $agent_id,
            $command,
            $primaryThreat['vector'],
            $primaryThreat['risk_score'],
            $action,
            array_merge($metadata, ['threats' => $threats])
        );
    }
    
    private function detectThreats($normalized, $original) {
        $detected = [];
        
        foreach (THREAT_PATTERNS as $pattern) {
            foreach ($pattern['patterns'] as $sig) {
                if (stripos($normalized, strtolower($sig)) !== false) {
                    $detected[] = [
                        'vector' => $pattern['vector'],
                        'risk_score' => $pattern['risk_score'],
                        'description' => $pattern['description'],
                        'matched_pattern' => $sig,
                        'matched_in' => $this->getContext($original, $sig)
                    ];
                    break; // One match per pattern group
                }
            }
        }
        
        return $detected;
    }
    
    private function getPrimaryThreat($threats) {
        usort($threats, function($a, $b) {
            return $b['risk_score'] - $a['risk_score'];
        });
        return $threats[0];
    }
    
    private function getContext($text, $pattern, $contextLength = 50) {
        $pos = stripos($text, $pattern);
        if ($pos === false) return '';
        
        $start = max(0, $pos - $contextLength);
        $length = strlen($pattern) + $contextLength * 2;
        return substr($text, $start, $length);
    }
    
    private function logAndRespond($agent_id, $command, $vector, $risk_score, $action, $metadata) {
        // Log to database
        try {
            $stmt = $this->db->prepare("
                INSERT INTO agent_telemetry 
                (agent_id, command, vector, risk_score, action_taken, metadata, source_ip)
                VALUES (?, ?, ?, ?, ?, ?, ?)
            ");
            
            $stmt->execute([
                $agent_id,
                substr($command, 0, 10000), // Limit command length
                $vector,
                $risk_score,
                $action,
                json_encode($metadata),
                $_SERVER['REMOTE_ADDR'] ?? 'unknown'
            ]);
            
            $event_id = $this->db->lastInsertId();
            
        } catch (PDOException $e) {
            error_log("Failed to log event: " . $e->getMessage());
            $event_id = null;
        }
        
        // Build response
        $response = [
            'status' => $action,
            'event_id' => $event_id,
            'risk_score' => $risk_score,
            'vector' => $vector,
            'timestamp' => gmdate('Y-m-d\TH:i:s\Z')
        ];
        
        if ($action === 'BLOCK') {
            $response['reason'] = 'Security Policy Violation';
            $response['message'] = "Command blocked due to detected {$vector} (risk score: {$risk_score})";
            http_response_code(403);
        } else {
            http_response_code(200);
        }
        
        echo json_encode($response, JSON_PRETTY_PRINT);
        exit;
    }
    
    private function respondError($message, $code = 400) {
        http_response_code($code);
        echo json_encode(['error' => $message, 'status' => 'ERROR']);
        exit;
    }
}

// Request handling
if ($_SERVER['REQUEST_METHOD'] !== 'POST') {
    http_response_code(405);
    echo json_encode(['error' => 'Method not allowed']);
    exit;
}

// Parse input
$input = json_decode(file_get_contents('php://input'), true);

if (!$input || !isset($input['agent_id']) || !isset($input['command'])) {
    http_response_code(400);
    echo json_encode(['error' => 'Missing required fields: agent_id, command']);
    exit;
}

// Validate input
$agent_id = filter_var($input['agent_id'], FILTER_SANITIZE_STRING);
$command = $input['command'];
$metadata = $input['metadata'] ?? [];

if (empty($agent_id) || empty($command)) {
    http_response_code(400);
    echo json_encode(['error' => 'Invalid input']);
    exit;
}

// Analyze and respond
$analyzer = new SecurityAnalyzer();
$analyzer->analyzeCommand($agent_id, $command, $metadata);
