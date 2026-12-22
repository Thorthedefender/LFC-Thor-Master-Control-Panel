# LFC-Thor-Master-Control-Panel

Owner-only management of LFC server, application and database systems. Thor confirmed **Windows EXE and dedicated Android app only** on 2026-12-22, superseding the earlier browser proposal. One versioned LFC-owned control service, explicit target operations, shared authorization and audit. Separate from staff and attendee apps; no browser panel.

**Development status:** Transaction 000.01 scope baseline. No runtime, live privileged access or production connections yet.

- Server: managed host/service inventory, health, diagnostics and approved lifecycle operations.
- Application: version/configuration validation, synthetic update/restart/rollback and health.
- Database: integrity, schema/migration preview, encrypted backup and isolated restore/recovery; no arbitrary SQL or direct cross-service database access.
- Native Windows/Android: distinct owner client audiences, MFA/step-up, scopes and secure OS custody; typed previews and audited operations with stable IDs.
- Production deployment, destructive actions, live funds, real privileges/enrollment and official signing remain separately gated. No GitHub Actions without Thor's approval.

[Build/scope plan](docs/BUILD_SCOPE_PLAN.md) | [Initial scope](docs/transactions/000-SCOPE.md) | [Owner amendment](docs/transactions/000.01-NATIVE_MANAGEMENT.md) | [Operating charter](https://github.com/Thorthedefender/LFC-Foundation/blob/main/docs/LFC_DOT_OPERATING_CHARTER.md)

Follow Rules 1/1.1 and modular source, synthetic fixtures, exact upstream pins, local tests, reviewed changes and rollback evidence. Thor retains final product authority.
