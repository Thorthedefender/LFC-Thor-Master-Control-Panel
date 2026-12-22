# LFC-Thor-Master-Control-Panel

Owner-only administration and oversight for Louisiana Furry Convention, LLC's interconnected LFC systems. Thor approved both a native Windows application and private browser interface on 2026-12-22. One shared LFC-owned control service and authorization/audit contract; neither UI is an independent source of truth.

**Development status:** Transaction 000 scope baseline. No functional control panel, production connection or live privileges are enabled. [Operating charter](https://github.com/Thorthedefender/LFC-Foundation/blob/main/docs/LFC_DOT_OPERATING_CHARTER.md).

- Surface service health, versions, event status, reconciliation and bounded operational summaries through owning provider APIs.
- Separate, freshly authenticated owner realm and explicit event/org scopes; ordinary staff and attendee credentials never authorize this panel.
- Keep real secrets, private records and live deployment out of this public source repository.
- All privileged changes must be narrowly typed, auditable, idempotent, previewable and performed by the owning service. Owner approval remains mandatory for production deployment, destructive operations, financial commitments and live payments. No arbitrary command execution.
- Apply Rules 1 and 1.1; modular LFC-owned code, standard audited crypto/OS APIs, pinned transitional dependencies and local tests. No GitHub Actions without Thor's prior approval.

See the [build/scope plan](docs/BUILD_SCOPE_PLAN.md) and [Transaction 000 evidence](docs/transactions/000-SCOPE.md). Product acceptance remains with Thor.
