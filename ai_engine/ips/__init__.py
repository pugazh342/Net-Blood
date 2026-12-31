"""Net-Blood Intrusion Prevention (IPS) subsystem.

The package mirrors the Rust ``enforcement`` crate: a framework-free policy
core, a cross-platform firewall adapter layer, a SQLite-backed service and a
FastAPI router under ``/api/v1/ips``. The default firewall adapter is
``dry-run`` so enabling prevention never changes the host firewall unless an
operator explicitly configures ``AI_NIDS_IPS_FIREWALL``.
"""
