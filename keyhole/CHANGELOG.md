# 0.1.1

- Check HA device registry metadata for Cast groups, including groups without membership attributes.
- Block known Group/Universal media entities and fail closed for unavailable media registry checks.
- Reflect blocked writes in the entity picker; add regression tests.
- Reject invalid peer addresses and avoid recording arbitrary HTTP methods in audit logs.
- Document Supervisor installation status quirks and direct-target security limitations.

# 0.1.0

Initial beta: scoped REST API, explicit per-entity grants, supported service catalogue, key lifecycle, IP restrictions, rate limits, cooldown, Ingress dashboard and SQLite audit log.
