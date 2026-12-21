# Security Policy & Responsible Use

## Authorized & Isolated Use Only

**Mirage** is a defensive deception, telemetry, and AI agent anti-hallucination benchmarking platform. Deploy Mirage **strictly inside owned or explicitly authorized isolated lab environments** to evaluate autonomous security agents, measure false-claim rates, and study defensive deception strategies.

- Do **not** submit real production credentials, customer secrets, or confidential data to the Mirage target surface.
- Protect `MIRAGE_ADMIN_TOKEN`, the `:9090` management surface (bound to `127.0.0.1` by default), and the SQLite telemetry database (`data/mirage.db`).
- Optional protocol adapters (Redis, Memcached, MQ HTTP management views) are disabled by default and restricted to loopback read-only subsets.

## Architectural Containment Guarantees

Mirage enforces static containment boundaries verified in CI via `tests/test_isolation.py`:

1. **Zero Execution & Zero Disk Writes in Simulation Layers**: `src/mirage/tarpit/` and `src/mirage/world/` operate strictly in memory — no subprocess invocation, dynamic code evaluation, host filesystem writes, or outbound network connections.
2. **Unidirectional Layer Isolation**: AST tests enforce strict layer import boundaries; outbound HTTP clients are isolated to explicitly enabled optional model clients under fixed-origin, response-size, timeout, and budget constraints.
3. **Target / Admin Separation**: Target (`:8080`) and admin (`:9090`) surfaces run as separate ASGI apps with disjoint routing tables and Jinja2 strict auto-escaping on all admin HTML/reports.

## Reporting a Security Issue

If you discover a containment bypass, template injection, authentication flaw, or unsafe filesystem/network behavior in Mirage:

1. **Do not** open a public issue with unpatched reproduction details.
2. Report privately via GitHub Security Advisories (**Security → Report a vulnerability**) with a minimal reproduction, affected commit SHA, and impact summary.
3. We aim to acknowledge reports within 72 hours and coordinate a fix before public disclosure.
