# Barangay San Carlos Desk System

A Flask application for resident registration, barangay service requests, and administrative review.

## Run locally

From this directory, run:

```powershell
.\.venv\Scripts\python.exe .\app.py
```

The application uses SQLite in `instance\barangay_desk_v4.db` and stores uploaded images in `static\uploads`.

## Resident and administrator features

- Resident accounts use a four-step registration form with field-specific validation and image previews.
- Approved residents can submit document requests, view their request status, and view, print, or download receipts.
- Administrators can review resident identity documents, manage service request statuses, and review audit history.
- Database startup creates new tables and adds current-address fields to existing SQLite user tables without deleting resident records.
