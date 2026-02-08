# Security Policy

## Supported Versions

| Version | Supported          |
| ------- | ------------------ |
| Latest  | :white_check_mark: |

## Reporting a Vulnerability

If you discover a security vulnerability in AI-Sentinel-Guardrail, please report it responsibly:

### Where to Report

1. **GitHub Security Advisories** (Preferred): Use the "Security" tab on this repository
2. **Email**: [Your contact email or create security@yourdomain.com]

### What to Include

- Description of the vulnerability
- Steps to reproduce
- Potential impact
- Suggested fix (if any)

### Response Timeline

- **Initial Response**: Within 48 hours
- **Status Update**: Within 7 days
- **Fix Timeline**: Depends on severity (critical: 7 days, high: 30 days, medium: 90 days)

## Security Best Practices for Users

When deploying this system:

1. **Authentication**: Add API authentication before production use
2. **HTTPS Only**: Never deploy without TLS in production
3. **Database Security**: Use strong passwords and limit privileges
4. **Access Control**: Restrict dashboard access to authorized personnel
5. **Regular Updates**: Keep all dependencies up to date
6. **Monitoring**: Monitor the monitor - implement watchdog processes
7. **Audit Logs**: Enable comprehensive logging and review regularly

## Scope

**In Scope:**
- Security vulnerabilities in the monitoring system itself
- Bypass techniques for the threat detection patterns
- SQL injection, XSS, or other web vulnerabilities
- Authentication/authorization weaknesses
- Privilege escalation issues

**Out of Scope:**
- Theoretical AI safety research (not implementation bugs)
- Social engineering attacks against end users
- DDoS attacks
- Issues in third-party dependencies (report to upstream)

## Responsible Disclosure

We follow a coordinated disclosure model:

1. Report the vulnerability privately
2. Allow reasonable time for a fix (typically 90 days)
3. Public disclosure only after patch is available
4. Credit will be given to reporters (unless anonymity requested)

## Hall of Fame

Security researchers who responsibly disclose vulnerabilities will be acknowledged here (with permission).

---

Thank you for helping keep AI-Sentinel-Guardrail secure!
