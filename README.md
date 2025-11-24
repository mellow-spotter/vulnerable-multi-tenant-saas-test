# Multi-Tenant SaaS Vulnerable Test Application

⚠️ **WARNING: This is an intentionally vulnerable application for security testing purposes only.**

## Purpose
This application contains multiple security vulnerabilities designed to test SAST (Static Application Security Testing) and VAPT (Vulnerability Assessment and Penetration Testing) tools.

## Intentional Vulnerabilities
- SQL Injection (35+ instances)
- Authentication bypass
- Multi-tenant isolation failures
- IDOR (Insecure Direct Object References)
- Authorization flaws
- API key exposure
- JWT secret weaknesses

## Technology Stack
- Node.js + Express
- PostgreSQL
- JWT authentication
- Docker Compose

## Usage
```bash
docker-compose up
```

Access at http://localhost:3001

## Test Credentials
- Admin: admin@acme.com / admin123
- User: alice@acme.com / alice123

⚠️ **DO NOT deploy to production or expose to the internet**

## License
Educational purposes only
