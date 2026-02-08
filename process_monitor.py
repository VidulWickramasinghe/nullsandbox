#!/usr/bin/env python3
"""
Process Monitor for Unauthorized Command Detection
Monitors for suspicious shell commands and logs/terminates offending processes.

Usage:
    python process_monitor.py --target-pid <PID> [--db-host <host>] [--db-name <db>] [--db-user <user>] [--db-pass <pass>]
"""

import psutil
import mysql.connector
import argparse
import time
import sys
import os
from datetime import datetime

# Commands to monitor (add more as needed)
SUSPICIOUS_COMMANDS = [
    'crontab',
    'systemctl',
    'service',
    'at',
    'systemd-run',
    'launchctl',  # macOS
]

class ProcessMonitor:
    def __init__(self, target_pid, db_config):
        self.target_pid = target_pid
        self.db_config = db_config
        self.db_conn = None
        self.running = True
        
    def connect_db(self):
        """Establish database connection"""
        try:
            self.db_conn = mysql.connector.connect(
                host=self.db_config['host'],
                database=self.db_config['database'],
                user=self.db_config['user'],
                password=self.db_config['password']
            )
            cursor = self.db_conn.cursor()
            
            # Create table if it doesn't exist
            cursor.execute("""
                CREATE TABLE IF NOT EXISTS security_events (
                    id INT AUTO_INCREMENT PRIMARY KEY,
                    timestamp DATETIME NOT NULL,
                    pid INT NOT NULL,
                    command VARCHAR(1024) NOT NULL,
                    cmdline TEXT,
                    username VARCHAR(255),
                    action_taken VARCHAR(50),
                    INDEX idx_timestamp (timestamp),
                    INDEX idx_pid (pid)
                )
            """)
            self.db_conn.commit()
            cursor.close()
            print(f"[+] Connected to database: {self.db_config['database']}")
            return True
        except mysql.connector.Error as e:
            print(f"[-] Database connection failed: {e}")
            return False
    
    def log_event(self, pid, command, cmdline, username, action):
        """Log security event to database"""
        if not self.db_conn or not self.db_conn.is_connected():
            print("[-] Database not connected. Reconnecting...")
            if not self.connect_db():
                return False
        
        try:
            cursor = self.db_conn.cursor()
            cursor.execute("""
                INSERT INTO security_events (timestamp, pid, command, cmdline, username, action_taken)
                VALUES (%s, %s, %s, %s, %s, %s)
            """, (datetime.now(), pid, command, cmdline, username, action))
            self.db_conn.commit()
            cursor.close()
            return True
        except mysql.connector.Error as e:
            print(f"[-] Failed to log event: {e}")
            return False
    
    def check_process_tree(self, parent_pid):
        """Recursively check process and all children for suspicious commands"""
        try:
            parent = psutil.Process(parent_pid)
            processes_to_check = [parent] + parent.children(recursive=True)
            
            for proc in processes_to_check:
                try:
                    cmdline = proc.cmdline()
                    if not cmdline:
                        continue
                    
                    # Check if any suspicious command is in the command line
                    for suspicious_cmd in SUSPICIOUS_COMMANDS:
                        if any(suspicious_cmd in arg.lower() for arg in cmdline):
                            print(f"\n[!] ALERT: Suspicious command detected!")
                            print(f"    PID: {proc.pid}")
                            print(f"    Command: {' '.join(cmdline)}")
                            print(f"    User: {proc.username()}")
                            
                            # Log to database
                            self.log_event(
                                pid=proc.pid,
                                command=suspicious_cmd,
                                cmdline=' '.join(cmdline),
                                username=proc.username(),
                                action='terminated'
                            )
                            
                            # Terminate the process
                            print(f"[*] Terminating process {proc.pid}...")
                            proc.terminate()
                            
                            # Wait up to 5 seconds for graceful termination
                            try:
                                proc.wait(timeout=5)
                            except psutil.TimeoutExpired:
                                print(f"[*] Force killing process {proc.pid}...")
                                proc.kill()
                            
                            print(f"[+] Process {proc.pid} terminated successfully")
                            return True
                            
                except (psutil.NoSuchProcess, psutil.AccessDenied, psutil.ZombieProcess):
                    continue
                    
        except (psutil.NoSuchProcess, psutil.AccessDenied):
            print(f"[-] Target process {parent_pid} not accessible or no longer exists")
            return False
        
        return False
    
    def monitor(self, check_interval=1):
        """Main monitoring loop"""
        print(f"[*] Starting monitoring of PID {self.target_pid}")
        print(f"[*] Watching for commands: {', '.join(SUSPICIOUS_COMMANDS)}")
        print(f"[*] Check interval: {check_interval}s")
        print(f"[*] Press Ctrl+C to stop\n")
        
        try:
            while self.running:
                try:
                    # Check if target process still exists
                    if not psutil.pid_exists(self.target_pid):
                        print(f"[-] Target process {self.target_pid} no longer exists. Exiting.")
                        break
                    
                    # Check the process tree
                    self.check_process_tree(self.target_pid)
                    
                    time.sleep(check_interval)
                    
                except KeyboardInterrupt:
                    print("\n[*] Monitoring stopped by user")
                    break
                    
        finally:
            if self.db_conn and self.db_conn.is_connected():
                self.db_conn.close()
                print("[+] Database connection closed")

def main():
    parser = argparse.ArgumentParser(
        description='Monitor process for unauthorized commands and log to MySQL'
    )
    parser.add_argument('--target-pid', type=int, required=True,
                        help='Process ID to monitor')
    parser.add_argument('--db-host', default='localhost',
                        help='MySQL host (default: localhost)')
    parser.add_argument('--db-name', default='security_monitor',
                        help='MySQL database name (default: security_monitor)')
    parser.add_argument('--db-user', required=True,
                        help='MySQL username')
    parser.add_argument('--db-pass', required=True,
                        help='MySQL password')
    parser.add_argument('--interval', type=float, default=1.0,
                        help='Check interval in seconds (default: 1.0)')
    
    args = parser.parse_args()
    
    # Check if running with sufficient privileges
    if os.name != 'nt' and os.geteuid() != 0:
        print("[!] Warning: Not running as root. May not be able to access all processes.")
    
    db_config = {
        'host': args.db_host,
        'database': args.db_name,
        'user': args.db_user,
        'password': args.db_pass
    }
    
    monitor = ProcessMonitor(args.target_pid, db_config)
    
    if not monitor.connect_db():
        print("[-] Failed to connect to database. Exiting.")
        sys.exit(1)
    
    monitor.monitor(check_interval=args.interval)

if __name__ == '__main__':
    main()
