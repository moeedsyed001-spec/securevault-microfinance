"""
SecureVault Micro-Finance — Hybrid Access Control Engine (Task 4).

Model: Hybrid RBAC + Resource Ownership (ABAC-lite) + Mandatory Append-Only Audit Policy.
- Role-Based Access Control (RBAC): maps the four stakeholder groups (officer, auditor,
  customer, it) to least-privilege page and API permissions.
- Ownership enforcement: customers may only read their own loan application and profile
  (prevents Insecure Direct Object Reference / IDOR).
- Append-Only Audit Policy (MAC-like rule): NO role — not even IT operations or Auditor —
  is granted edit or delete permissions on the audit log.
"""

from __future__ import annotations

from typing import Dict, List

ROLE_LABELS: Dict[str, str] = {
    "officer": "Loan officer",
    "auditor": "Auditor",
    "customer": "Customer",
    "it": "IT operations",
}

PAGES: Dict[str, str] = {
    "apps": "Applications",
    "cust": "Customer records",
    "audit": "Audit log",
    "access": "Access matrix",
    "cdash": "Dashboard",
    "mine": "Loans",
    "sec": "Network defence",
    "phish": "Phishing exercise",
    "threat": "Threats",
}

# Canonical page-level permissions (matches UI prototype ALLOW map)
PAGE_ALLOW: Dict[str, List[str]] = {
    "apps": ["officer"],
    "cust": ["officer"],
    "audit": ["auditor"],
    "access": ["auditor", "it"],
    "cdash": ["customer"],
    "mine": ["customer"],
    "sec": ["it"],
    "phish": ["it"],
    "threat": ["it"],
}

# Default landing page per role after sign-in
DEFAULT_PAGE: Dict[str, str] = {
    "officer": "apps",
    "auditor": "audit",
    "customer": "cdash",
    "it": "sec",
}

# Human-readable access control matrix served to Auditor & IT operations
ACCESS_MATRIX = [
    {
        "action": "View application queue",
        "officer": "✓",
        "auditor": "–",
        "customer": "–",
        "it": "–",
    },
    {
        "action": "Approve or reject loan",
        "officer": "✓",
        "auditor": "–",
        "customer": "–",
        "it": "–",
    },
    {
        "action": "Read full customer record",
        "officer": "✓ (logged)",
        "auditor": "–",
        "customer": "Own only",
        "it": "–",
    },
    {
        "action": "Read audit log",
        "officer": "–",
        "auditor": "✓",
        "customer": "–",
        "it": "Read-only",
    },
    {
        "action": "Change firewall rules",
        "officer": "–",
        "auditor": "–",
        "customer": "–",
        "it": "✓",
    },
    {
        "action": "Edit or delete audit entries",
        "officer": "–",
        "auditor": "–",
        "customer": "–",
        "it": "–",
    },
]


def is_page_allowed(role: str, page_key: str) -> bool:
    """Return True if the role is permitted to access the specified page/resource."""
    return role in PAGE_ALLOW.get(page_key, [])


def is_owner(session_email: str, record_owner_email: str) -> bool:
    """Enforce customer resource ownership to prevent IDOR attacks."""
    return session_email.strip().lower() == record_owner_email.strip().lower()
