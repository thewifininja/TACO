# TACO repository guidance

- Read [the continuity document](docs/continuity.md) when resuming work or after context compaction. Update it after meaningful changes with completed work, verification, open decisions, and the next concrete step.
- Keep identity synchronization, policy evaluation, credential lifecycle, and infrastructure reconciliation independently executable. Put vendor-specific API shapes and assumptions inside adapters.
- Scope imported identities, groups, OUs, sync jobs, and policy selections to a directory connection and its stable provider object IDs. Preserve support for simultaneous external connections and avoid inferring equivalence from a shared email or name.
- Use clear names, explicit service boundaries, and existing project conventions. Avoid speculative abstractions.
- Build all browser-facing screens as custom TACO views, including sign-in, administration, and error pages. Keep Django internal. Leave `django.contrib.admin` uninstalled and register no Django admin routes, including in development.
- Keep administrator authentication separate from synced identities. Enforce authorization server-side. Keep plaintext credentials and provider secrets out of logs, ordinary responses, job payloads, fixtures, images, and Git. Use authenticated encryption for recoverable secrets and keep keys outside the database.
- Keep first-run administrator setup local and persist completion in the database. Recovery of a lost administrator uses the deployment host.
- Validate TLS by default and support private CAs explicitly. Use the minimum provider permissions. Verify provider behavior against primary documentation and use a lab before enabling infrastructure writes.
- Treat a failed or incomplete sync as a failed run. Preserve the last good snapshot. Require confirmed ownership and an explicit change preview for destructive infrastructure operations.
- Review migrations for existing data, constraints, upgrade compatibility, and recovery. Preserve supported configurations and documented behavior across upgrades. Document intentional breaking changes and the upgrade path.
- Verify changes through normal entry points. Use mock providers in routine tests and PostgreSQL for database integration tests. Cover authorization, incomplete sync, retries, and ambiguous outcomes when changing those paths.
- Update architecture and operator documentation alongside relevant behavior changes. Record consequential decisions and unresolved trade-offs in the project documentation.
