# AuthHoc

An OAuth 2 / OpenID Connect server for ad-hoc deployments, with a Claims API so relying clients can
attach their own per-user claims.

- Plan: [`PLAN.md`](PLAN.md) · Requirements: [`Requirements.md`](Requirements.md)
- Configuration & deployment: [`deploy/README.md`](deploy/README.md)

## Quick start

```bash
dotnet run --project src/AuthHoc          # http://localhost:5000, in-memory DB, seeds seed.example.json in Development
dotnet test
```

Tailwind CSS builds automatically before `dotnet build` when `npm` is on the path (first run installs
`node_modules`). Without Node the build still succeeds; pass `-p:SkipTailwind=true` to skip explicitly.
