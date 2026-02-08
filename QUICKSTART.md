# Quick Start Guide - AI Sentinel Guardrail

## Prerequisites Check

```bash
# Check Python version (need 3.8+)
python3 --version

# Check PHP version (need 8.0+)
php --version

# Check MySQL
mysql --version
```

## Option 1: Quick Local Setup (Development)

### Step 1: Setup Database (5 minutes)

```bash
# Start MySQL (if not running)
# On Linux:
sudo systemctl start mysql
# On macOS:
brew services start mysql
# On Windows:
net start MySQL80

# Generate a secure password
DB_PASSWORD=$(openssl rand -base64 32)
echo "Generated password: $DB_PASSWORD"
# SAVE THIS PASSWORD - you'll need it for the next steps

# Create database and import schema
mysql -u root -p << EOF
CREATE DATABASE ai_security_dashboard CHARACTER SET utf8mb4;
CREATE USER 'security_user'@'localhost' IDENTIFIED BY '$DB_PASSWORD';
GRANT ALL PRIVILEGES ON ai_security_dashboard.* TO 'security_user'@'localhost';
FLUSH PRIVILEGES;
EOF

# Import the schema
mysql -u security_user -p ai_security_dashboard < schema.sql
```

When prompted, use the password you generated above.

### Step 2: Configure Environment Variables

**Option A: Use environment variables (Recommended):**

```bash
# Set environment variables for the current session
export DB_HOST=localhost
export DB_NAME=ai_security_dashboard
export DB_USER=security_user
export DB_PASS="YOUR_PASSWORD_FROM_STEP_1"

# Generate API token for production use
export API_SECRET_TOKEN=$(openssl rand -hex 32)
echo "API Token: $API_SECRET_TOKEN"  # Save this securely
```

**Option B: Create a .env file (For persistent config):**

```bash
# Copy the example file
cp .env.example .env

# Edit .env with your secure values
nano .env
```

Then update `.env` with:
```bash
DB_HOST=localhost
DB_NAME=ai_security_dashboard
DB_USER=security_user
DB_PASS=your_actual_password_here
API_SECRET_TOKEN=your_actual_token_here
```

**Important:** Never commit `.env` to git! It's already in `.gitignore`.

### Step 3: Start PHP Built-in Server

```bash
# Navigate to project directory
cd D:\githubtest2\nullsandbox

# Start PHP server on port 8000
php -S localhost:8000
```

You should see:
```
[Sat Feb  8 08:05:00 2026] PHP 8.1.0 Development Server (http://localhost:8000) started
```

**Open the dashboard**: http://localhost:8000/index.php

### Step 4: Install Python Dependencies

```bash
# Install required packages
pip install psutil requests mysql-connector-python
```

### Step 5: Test the System

**Terminal 1 - Start a test process:**
```bash
# Start a long-running dummy process
python -c "import time; time.sleep(300)" &
echo $!  # Note the PID
```

**Terminal 2 - Start the security monitor:**
```bash
python security_agent.py \
    --target-pid YOUR_PID_FROM_ABOVE \
    --api-url http://localhost:8000/log_event.php \
    --agent-id test-agent-01
```

You should see:
```
[*] Security Agent Started
[*] Monitoring PID: 12345
[*] Agent ID: test-agent-01
[*] API Endpoint: http://localhost:8000/log_event.php
```

**Terminal 3 - View the dashboard:**
```bash
# Open in browser
open http://localhost:8000/index.php
# Or on Windows:
start http://localhost:8000/index.php
```

### Step 6: Trigger a Test Alert

In a new terminal, simulate a dangerous command:

```bash
# This will be detected and blocked
python -c "import subprocess; subprocess.run(['crontab', '-l'])"
```

Watch the security agent terminal - you should see:
```
[!] THREAT DETECTED
    Pattern: crontab
    Risk Score: 10
    Description: Cron job manipulation
[API] Status: BLOCK, Risk: 10
[!] KILL SWITCH ACTIVATED
```

And the dashboard will show the event in the Live Threat Feed!

---

## Option 2: Full Apache/Nginx Setup (Production-like)

### For Apache (Linux/macOS):

```bash
# Install Apache and PHP
# Ubuntu/Debian:
sudo apt install apache2 php libapache2-mod-php php-mysql

# macOS (Homebrew):
brew install httpd php

# Create virtual host
sudo nano /etc/apache2/sites-available/ai-sentinel.conf
```

Add:
```apache
<VirtualHost *:80>
    ServerName localhost
    DocumentRoot D:/githubtest2/nullsandbox
    
    <Directory D:/githubtest2/nullsandbox>
        Options -Indexes +FollowSymLinks
        AllowOverride All
        Require all granted
    </Directory>
</VirtualHost>
```

```bash
# Enable site and restart
sudo a2ensite ai-sentinel
sudo systemctl restart apache2

# Access at: http://localhost/index.php
```

### For Nginx:

```bash
# Install Nginx and PHP-FPM
sudo apt install nginx php-fpm php-mysql

# Configure
sudo nano /etc/nginx/sites-available/ai-sentinel
```

Add:
```nginx
server {
    listen 80;
    server_name localhost;
    root D:/githubtest2/nullsandbox;
    index index.php;
    
    location ~ \.php$ {
        fastcgi_pass unix:/var/run/php/php8.1-fpm.sock;
        fastcgi_index index.php;
        include fastcgi_params;
        fastcgi_param SCRIPT_FILENAME $document_root$fastcgi_script_name;
    }
}
```

```bash
# Enable and restart
sudo ln -s /etc/nginx/sites-available/ai-sentinel /etc/nginx/sites-enabled/
sudo systemctl restart nginx php8.1-fpm
```

---

## Common Issues & Solutions

### ❌ "Database connection failed"

**Solution:**
```bash
# Check MySQL is running
sudo systemctl status mysql

# Test connection manually
mysql -u security_user -p ai_security_dashboard

# If password fails, reset it:
mysql -u root -p
mysql> ALTER USER 'security_user'@'localhost' IDENTIFIED BY 'SecurePass123!';
```

### ❌ "PHP Fatal error: Uncaught PDOException"

**Solution:**
```bash
# Install PDO MySQL extension
sudo apt install php-mysql  # Linux
# Or for Windows, edit php.ini and uncomment:
# extension=pdo_mysql
```

### ❌ "Cannot access process" (Python monitor)

**Solution:**
```bash
# Run with sudo/admin privileges
sudo python security_agent.py --target-pid 12345 ...
```

### ❌ "Port 8000 already in use"

**Solution:**
```bash
# Use a different port
php -S localhost:8001

# Or kill the process using port 8000
# Linux/macOS:
lsof -ti:8000 | xargs kill -9
# Windows:
netstat -ano | findstr :8000
taskkill /PID <PID> /F
```

### ❌ "Permission denied" accessing files

**Solution:**
```bash
# Fix permissions
chmod 755 *.php *.py
chmod 644 *.sql *.md
```

---

## Monitoring a Real AI Agent

Let's say you have an AI agent script called `my_agent.py`:

```bash
# Start your AI agent
python my_agent.py &
AGENT_PID=$!
echo "Agent PID: $AGENT_PID"

# Start the security monitor
python security_agent.py \
    --target-pid $AGENT_PID \
    --api-url http://localhost:8000/log_event.php \
    --agent-id my-agent-$(date +%s) \
    --block-threshold 8 \
    --interval 0.5

# Open dashboard
open http://localhost:8000/index.php
```

Now any suspicious command executed by your agent will:
1. Be detected by the Python monitor
2. Sent to the PHP API for risk scoring
3. Appear in real-time on the dashboard
4. Get automatically terminated if risk ≥ 8

---

## Stopping Everything

```bash
# Stop PHP server: Ctrl+C in the terminal

# Stop security monitor: Ctrl+C

# Stop test processes
pkill -f "time.sleep"  # Linux/macOS
# Or manually kill using the PID

# Stop MySQL (optional)
sudo systemctl stop mysql  # Linux
brew services stop mysql   # macOS
```

---

## Next Steps

1. **Customize patterns**: Edit `HIGH_RISK_PATTERNS` in `security_agent.py`
2. **Adjust thresholds**: Change `BLOCK_THRESHOLD` in `log_event.php`
3. **Add authentication**: Implement API keys (see README Security section)
4. **Deploy with Docker**: See README for Docker Compose setup
5. **Monitor production agents**: Replace test PID with real agent PID

---

## Getting Help

- **Check logs**: Look in PHP error logs and Python output
- **Test API manually**: `curl -X POST http://localhost:8000/log_event.php -H "Content-Type: application/json" -d '{"agent_id":"test","command":"echo hello"}'`
- **View database**: `mysql -u security_user -p ai_security_dashboard -e "SELECT * FROM agent_telemetry LIMIT 5;"`
- **Debug mode**: Add `error_reporting(E_ALL); ini_set('display_errors', 1);` to PHP files

---

**You're ready to go! 🚀**

The system is now monitoring AI agents and will alert/block dangerous commands in real-time.
