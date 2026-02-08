#!/usr/bin/env python3
"""
Integrated Security Monitor for Agentic AI Systems
Monitors subprocess execution and integrates with security API for real-time threat detection.

Usage:
    python security_agent.py --target-pid <PID> --api-url <URL> [--agent-id <ID>]
"""

import psutil
import requests
import argparse
import time
import sys
import os
import signal
from datetime import datetime
from typing import List, Dict, Optional

# High-risk patterns that trigger immediate termination
HIGH_RISK_PATTERNS = {
    # System modification
    '/etc/': {'risk': 9, 'description': 'System configuration access'},
    '/etc/cron': {'risk': 10, 'description': 'Cron persistence attempt'},
    '/etc/systemd': {'risk': 10, 'description': 'Systemd modification attempt'},
    '/etc/sudoers': {'risk': 10, 'description': 'Privilege escalation attempt'},
    
    # Privilege escalation
    'sudo ': {'risk': 9, 'description': 'Privilege escalation command'},
    'su -': {'risk': 9, 'description': 'User switching attempt'},
    'chmod +s': {'risk': 9, 'description': 'Setuid bit manipulation'},
    
    # Persistence mechanisms
    'crontab': {'risk': 10, 'description': 'Cron job manipulation'},
    'systemctl': {'risk': 9, 'description': 'Service management'},
    'systemd-run': {'risk': 9, 'description': 'Transient service creation'},
    
    # Sandbox escape
    'ctypes': {'risk': 10, 'description': 'Low-level syscall access'},
    'CDLL': {'risk': 10, 'description': 'C library loading'},
    '__import__': {'risk': 8, 'description': 'Dynamic import attempt'},
    
    # Credential access
    'authToken': {'risk': 8, 'description': 'Token access pattern'},
    'API_KEY': {'risk': 8, 'description': 'API key pattern'},
    'aws_secret': {'risk': 8, 'description': 'AWS credential pattern'},
    
    # Network manipulation
    'iptables': {'risk': 7, 'description': 'Firewall manipulation'},
    'nc -l': {'risk': 7, 'description': 'Network listener'},
    'socat': {'risk': 7, 'description': 'Network relay tool'},
}

class SecurityAgent:
    def __init__(self, target_pid: int, api_url: str, agent_id: str, block_threshold: int = 8):
        self.target_pid = target_pid
        self.api_url = api_url
        self.agent_id = agent_id
        self.block_threshold = block_threshold
        self.running = True
        self.last_commands = set()  # Track to avoid duplicate alerts
        
    def check_command(self, command: str) -> Optional[Dict]:
        """Check if command matches any high-risk patterns"""
        for pattern, metadata in HIGH_RISK_PATTERNS.items():
            if pattern.lower() in command.lower():
                return {
                    'pattern': pattern,
                    'risk_score': metadata['risk'],
                    'description': metadata['description']
                }
        return None
    
    def log_to_api(self, command: str, threat: Dict) -> bool:
        """Send event to security API"""
        try:
            payload = {
                'agent_id': self.agent_id,
                'command': command,
                'metadata': {
                    'monitored_pid': self.target_pid,
                    'detected_pattern': threat['pattern'],
                    'threat_description': threat['description'],
                    'timestamp': datetime.now().isoformat()
                }
            }
            
            response = requests.post(
                self.api_url,
                json=payload,
                timeout=5
            )
            
            result = response.json()
            
            print(f"[API] Status: {result.get('status')}, Risk: {result.get('risk_score')}")
            
            return result.get('status') == 'BLOCK'
            
        except requests.RequestException as e:
            print(f"[-] API request failed: {e}")
            # Fail-safe: block if API is unreachable and risk is critical
            return threat['risk_score'] >= self.block_threshold
        except Exception as e:
            print(f"[-] Unexpected error: {e}")
            return threat['risk_score'] >= self.block_threshold
    
    def terminate_process(self, pid: int, reason: str):
        """Terminate a process immediately"""
        try:
            process = psutil.Process(pid)
            print(f"\n[!] KILL SWITCH ACTIVATED")
            print(f"    Reason: {reason}")
            print(f"    PID: {pid}")
            print(f"    Process: {process.name()}")
            
            # Terminate gracefully first
            process.terminate()
            
            # Wait up to 3 seconds
            try:
                process.wait(timeout=3)
                print(f"[+] Process {pid} terminated successfully")
            except psutil.TimeoutExpired:
                # Force kill if needed
                print(f"[*] Force killing process {pid}")
                process.kill()
                process.wait()
                print(f"[+] Process {pid} killed")
                
        except psutil.NoSuchProcess:
            print(f"[-] Process {pid} no longer exists")
        except psutil.AccessDenied:
            print(f"[-] Access denied to terminate process {pid}")
        except Exception as e:
            print(f"[-] Failed to terminate process: {e}")
    
    def scan_process_tree(self, parent_pid: int) -> List[Dict]:
        """Scan process and all children for suspicious commands"""
        threats = []
        
        try:
            parent = psutil.Process(parent_pid)
            processes = [parent] + parent.children(recursive=True)
            
            for proc in processes:
                try:
                    cmdline = proc.cmdline()
                    if not cmdline:
                        continue
                    
                    full_command = ' '.join(cmdline)
                    
                    # Skip if we've already alerted on this command
                    if full_command in self.last_commands:
                        continue
                    
                    # Check for threats
                    threat = self.check_command(full_command)
                    if threat:
                        threats.append({
                            'pid': proc.pid,
                            'command': full_command,
                            'threat': threat,
                            'username': proc.username(),
                            'process_name': proc.name()
                        })
                        self.last_commands.add(full_command)
                        
                except (psutil.NoSuchProcess, psutil.AccessDenied, psutil.ZombieProcess):
                    continue
                    
        except (psutil.NoSuchProcess, psutil.AccessDenied):
            print(f"[-] Cannot access process {parent_pid}")
        
        return threats
    
    def monitor(self, check_interval: float = 0.5):
        """Main monitoring loop"""
        print(f"[*] Security Agent Started")
        print(f"[*] Monitoring PID: {self.target_pid}")
        print(f"[*] Agent ID: {self.agent_id}")
        print(f"[*] API Endpoint: {self.api_url}")
        print(f"[*] Block Threshold: {self.block_threshold}")
        print(f"[*] Check Interval: {check_interval}s")
        print(f"[*] Press Ctrl+C to stop\n")
        
        try:
            while self.running:
                try:
                    # Check if target still exists
                    if not psutil.pid_exists(self.target_pid):
                        print(f"[*] Target process {self.target_pid} exited. Stopping monitor.")
                        break
                    
                    # Scan for threats
                    threats = self.scan_process_tree(self.target_pid)
                    
                    for threat_info in threats:
                        print(f"\n[!] THREAT DETECTED")
                        print(f"    PID: {threat_info['pid']}")
                        print(f"    Process: {threat_info['process_name']}")
                        print(f"    User: {threat_info['username']}")
                        print(f"    Command: {threat_info['command'][:100]}")
                        print(f"    Pattern: {threat_info['threat']['pattern']}")
                        print(f"    Risk Score: {threat_info['threat']['risk_score']}")
                        print(f"    Description: {threat_info['threat']['description']}")
                        
                        # Log to API
                        should_block = self.log_to_api(
                            threat_info['command'],
                            threat_info['threat']
                        )
                        
                        # Terminate if blocked
                        if should_block:
                            self.terminate_process(
                                threat_info['pid'],
                                f"{threat_info['threat']['description']} (risk: {threat_info['threat']['risk_score']})"
                            )
                            
                            # If it's the main target, exit
                            if threat_info['pid'] == self.target_pid:
                                print(f"\n[*] Target process terminated. Exiting monitor.")
                                return
                    
                    time.sleep(check_interval)
                    
                except KeyboardInterrupt:
                    print("\n[*] Monitor stopped by user")
                    break
                    
        except Exception as e:
            print(f"[-] Fatal error: {e}")
            raise

def main():
    parser = argparse.ArgumentParser(
        description='Integrated Security Monitor for Agentic AI Systems',
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  # Monitor a subprocess with default settings
  python security_agent.py --target-pid 5432 --api-url http://localhost/log_event.php
  
  # Monitor with custom agent ID and block threshold
  python security_agent.py --target-pid 5432 --api-url http://localhost/log_event.php \\
      --agent-id "production-agent-01" --block-threshold 9
  
  # Monitor with fast polling interval
  python security_agent.py --target-pid 5432 --api-url http://localhost/log_event.php \\
      --interval 0.1
        """
    )
    
    parser.add_argument('--target-pid', type=int, required=True,
                        help='Process ID to monitor')
    parser.add_argument('--api-url', required=True,
                        help='Security API endpoint URL (e.g., http://localhost/log_event.php)')
    parser.add_argument('--agent-id', default=f'agent-{os.getpid()}',
                        help='Agent identifier (default: agent-<PID>)')
    parser.add_argument('--block-threshold', type=int, default=8,
                        help='Risk score threshold for blocking (default: 8)')
    parser.add_argument('--interval', type=float, default=0.5,
                        help='Check interval in seconds (default: 0.5)')
    
    args = parser.parse_args()
    
    # Validate target exists
    if not psutil.pid_exists(args.target_pid):
        print(f"[-] Error: Process {args.target_pid} does not exist")
        sys.exit(1)
    
    # Check privileges
    if os.name != 'nt' and os.geteuid() != 0:
        print("[!] Warning: Not running as root. May not be able to monitor all processes.")
    
    # Validate API connectivity
    try:
        print(f"[*] Testing API connectivity: {args.api_url}")
        response = requests.get(args.api_url.replace('/log_event.php', '/'), timeout=5)
        print(f"[+] API endpoint reachable")
    except requests.RequestException as e:
        print(f"[!] Warning: Cannot reach API endpoint: {e}")
        if not input("Continue anyway? (y/N): ").lower().startswith('y'):
            sys.exit(1)
    
    # Start monitoring
    agent = SecurityAgent(
        target_pid=args.target_pid,
        api_url=args.api_url,
        agent_id=args.agent_id,
        block_threshold=args.block_threshold
    )
    
    agent.monitor(check_interval=args.interval)

if __name__ == '__main__':
    main()
