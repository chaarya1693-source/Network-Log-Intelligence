# ForensicsOS JSON API Reference

All endpoints under `/api/` return `application/json`.

## Authentication
- When `DJANGO_DEBUG=False` (production) or `FORENSICS_API_TOKEN` is set, include one of:
  - `Authorization: Bearer <FORENSICS_API_TOKEN>`
  - `X-API-Token: <FORENSICS_API_TOKEN>`
- Unauthenticated requests receive HTTP `401`.

## Endpoints

| Method | Path | Description |
|---|---|---|
| `GET` | `/api/stats/` | Event, evidence, and collector-run counts |
| `GET` | `/api/events/?type=&start=&end=&search=&page=` | Paginated event timeline |
| `GET` | `/api/evidence/` | Latest 100 `EvidenceFile` records |
| `GET` | `/api/collectors/` | Live collector statuses and recent `CollectorRun` rows |
| `POST` | `/api/collectors/start/` | Start a registered collector (`{"name": "FileCollector"}`) |
| `POST` | `/api/collectors/stop/` | Stop a registered collector (`{"name": "FileCollector"}`) |
| `POST` | `/api/network/import/` | Import a PCAP inside `FORENSICS_IMPORT_DIR` (`{"filepath": "..."}`) |
| `GET` | `/api/alerts/?status=&severity=` | List `SecurityAlert` rows |
| `POST` | `/api/alerts/<alert_id>/review/` | Review alert (`{"status": "escalated", "reviewed_by": "analyst"}`) |
| `GET` | `/api/risks/` | List `RiskAssessment` indicators |

