# PhishOps | Automated Phishing Investigation & Threat Intelligence Platform

## Overview

PhishOps is a full-stack cybersecurity platform designed to streamline phishing investigations and automate repetitive security operations tasks. It provides a centralized workspace for analyzing suspicious emails, extracting indicators of compromise (IOCs), enriching findings with external threat intelligence, and documenting investigation outcomes.

The project simulates a real-world SOC investigation workflow, from initial email ingestion to analyst disposition and recommended response actions.

## Key Features

### Automated Phishing Analysis
- Parses suspicious emails in `.eml` format.
- Extracts email headers, sender information, and authentication results.
- Identifies reported SPF, DKIM, and DMARC failures.
- Detects suspicious URLs, sender inconsistencies, and social engineering indicators.
- Generates explainable risk scores and severity classifications.
- Maps potential attack techniques to the MITRE ATT&CK framework.

### Threat Intelligence Integration
Integrates with three external threat intelligence providers to enrich extracted indicators:

| Provider | Capabilities |
|---|---|
| VirusTotal | Domain, URL, IP address, and file hash reputation |
| AbuseIPDB | IP reputation, abuse confidence scores, and report counts |
| URLhaus | Malware-related domain intelligence |

Threat intelligence results provide additional investigative context while allowing analysts to make independent security decisions.

### Indicator of Compromise Analysis
- Automated extraction of domains, URLs, and IP addresses.
- SHA-256 hashing of email attachments.
- URL defanging to reduce accidental interaction with suspicious links.
- Origin-based URL reputation lookups to limit sensitive data exposure.

### Investigation and Case Management
- Automatically generated investigation IDs.
- Centralized investigation history.
- Analyst notes, classifications, and case dispositions.
- Recommended containment and response actions.
- Exportable JSON investigation reports.

### Security and Access Management
- Role-based access control with administrator, analyst, and viewer roles.
- Secure password hashing using scrypt.
- Expiring bearer-token authentication.
- Audit logging for application activities.
- Environment-based credential management.

## Technology Stack

| Component | Technology |
|---|---|
| Frontend | React, Vite, HTML, CSS, JavaScript |
| Backend | Python, FastAPI |
| Database | PostgreSQL, SQLite |
| Authentication | Expiring bearer tokens, scrypt |
| Threat Intelligence | VirusTotal, AbuseIPDB, URLhaus |
| API Architecture | REST API, JSON |
| Deployment | Docker, Docker Compose |
| Testing | Pytest |

## Investigation Workflow

1. **Email Ingestion:** Upload a suspicious email into the investigation workspace.
2. **Automated Analysis:** Parse email headers, authentication results, attachments, and suspicious content.
3. **IOC Extraction:** Identify potentially relevant domains, URLs, IP addresses, and file hashes.
4. **Threat Intelligence Enrichment:** Retrieve reputation data from external security intelligence providers.
5. **Risk Assessment:** Review heuristic risk scores, detection findings, and candidate MITRE ATT&CK mappings.
6. **Analyst Disposition:** Document findings and determine the appropriate classification.
7. **Response and Reporting:** Review recommended response actions and export investigation results.

## Installation and Setup

### Prerequisites

- Docker and Docker Compose (for Docker deployment)
- Python 3 and Node.js (for local development)
- Threat intelligence API keys (optional)

### Docker Deployment

Clone the repository and navigate to the project directory.

Create the environment configuration:

```bash
cp .env.example .env
```

Set a strong, alphanumeric database password and add your threat intelligence credentials to the `.env` file.

```env
DB_PASSWORD=
VT_API_KEY=
ABUSEIPDB_API_KEY=
URLHAUS_API_KEY=
```

Build and start the application:

```bash
docker compose up --build -d
```

Create an administrator account:

```bash
docker compose exec phishops python -m backend.create_user admin --role admin
```

Access the application:

- Dashboard: http://localhost:8001
- API documentation: http://localhost:8001/docs

If port 8001 is already in use, modify the host port in `compose.yaml`.

### Local Development

The application also supports local deployment using SQLite.

Install the backend dependencies:

```bash
python -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
```

Build the frontend:

```bash
cd frontend
npm install
npm run build
cd ..
```

Create an administrator account and start the application:

```bash
python -m backend.create_user admin --role admin
uvicorn backend.main:app --host 127.0.0.1 --port 8000
```

A legacy interface is available when the React frontend has not been built.

## Security Considerations

PhishOps incorporates several security-focused design decisions:

- Suspicious URLs are never directly visited by the application.
- External requests are restricted to designated threat intelligence endpoints.
- URL reputation lookups are limited to origins to reduce sensitive data exposure.
- API credentials are stored in environment variables and excluded from version control.
- Full email bodies are not retained in the database.
- Application access is restricted through authentication and role-based permissions.
- Docker deployment is bound to the local loopback interface by default.

## Testing and Validation

### Automated Testing

Run the test suite:

```bash
pip install pytest
python -m pytest -q
```

Test coverage includes:

- Authentication and authorization
- Role-based access restrictions
- Investigation API workflows
- Session logout
- Mock threat intelligence responses
- URL privacy controls
- Attachment hashing

### Local Validation

Verified in a local SQLite deployment:

- React frontend build
- Administrator authentication
- Automated phishing investigation
- IOC extraction and risk scoring

## Current Scope and Future Development

PhishOps is designed as a local security operations platform and educational cybersecurity project rather than an internet-facing production service.

Authentication results are interpreted from reported email headers, and risk scores are heuristic rather than definitive maliciousness assessments. Threat intelligence enrichment provides additional context but does not currently modify the original risk score.

Planned improvements include:

- Advanced threat intelligence correlation
- Investigation timelines
- Automated response playbooks with analyst approval
- Threat intelligence caching and rate limiting
- Advanced MIME and attachment analysis
- Login rate limiting
- Tamper-resistant audit logging
- Analyst assignment and collaborative investigations
- SOC metrics and reporting dashboards
- Expanded integration and browser testing
