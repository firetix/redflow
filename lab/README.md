# RedFlow Lab Environment

## Quick Start

```bash
# Start all services
docker-compose up -d

# Check status
docker-compose ps

# View logs
docker-compose logs -f
```

## Services

| Service | URL | Credentials |
|---------|-----|-------------|
| PostgreSQL | localhost:5432 | redflow / redflow |
| DVWA | http://localhost:8080 | admin / password |

## DVWA Setup

1. Navigate to http://localhost:8080
2. Login with admin / password
3. Click "Create / Reset Database"
4. Set Security Level to "Low" for initial testing

## Known Vulnerabilities in DVWA (Low Security)

- SQL Injection on login and user ID lookup
- Command Injection on ping form
- File Upload arbitrary PHP
- XSS (Reflected and Stored)
- CSRF on password change
- File Inclusion (LFI/RFI)

## Teardown

```bash
docker-compose down -v  # -v removes volumes
```
