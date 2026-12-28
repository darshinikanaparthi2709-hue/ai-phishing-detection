# ER Diagram — PhishGuard AI
```mermaid
erDiagram
  USERS ||--o{ SCANNED_URLS : "submits"
  USERS ||--o{ EMAIL_SCANS : "submits"
  USERS ||--o{ DETECTION_RESULTS : "owns"
  USERS ||--o{ SCAN_HISTORY : "tracks"
  SCANNED_URLS ||--o| DETECTION_RESULTS : "evaluated as"
  EMAIL_SCANS ||--o| DETECTION_RESULTS : "evaluated as"
  DETECTION_RESULTS ||--o{ RISK_INDICATORS : "explains"
  DETECTION_RESULTS ||--o{ SCAN_HISTORY : "logged in"
```
