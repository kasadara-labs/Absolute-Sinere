<p align="center"><img src="assets/AbsoluteSinere_Logo_Pack/horizontal-light.png" alt="AbsoluteSinere" width="420"></p>

# AbsoluteSinere

**One Identity. Absolute Trust.** Website: [absolute-sinere.kasadara.com](https://absolute-sinere.kasadara.com). Source: [GitHub](https://github.com/kasadara-labs/Absolute-Sinere).

A self-hosted identity provider and authorization server. It supports:

- OAuth 2.0 / OpenID Connect: authorization code with PKCE, client credentials, rotating refresh tokens
- RFC 8628 device code with a QR shortcut
- QR-code cross-device browser login
- a SAML 2.0 IdP for SP-initiated SSO
- upstream OIDC federation (Entra ID, Okta)
- API keys and application-scoped RBAC
- an Angular admin portal

All dependencies are Microsoft-maintained: ASP.NET Core 10, EF Core 10, `Microsoft.IdentityModel`, `System.Security.Cryptography.Xml`, MSTest. The one exception is Angular for the admin UI. The protocol engines and the QR encoder are built in-house on .NET cryptography. See [ADR-0001](docs/adr/0001-v1-architecture-decisions.md).

> **Status:** V1 feature-complete for development. Before production you still need an independent security review, interoperability tests with real Entra ID and Okta tenants and real SAML SPs, and performance benchmarking. See [conformance-matrix.md](docs/conformance-matrix.md).

## Repository layout

| Path | Content |
|---|---|
| `src/AbsoluteSinere.Server` | ASP.NET Core host (modular monolith): `Protocols/Oidc`, `Protocols/Saml`, `Federation`, `CrossDevice`, `ApiKeys`, `Admin`, `Qr`, `Infrastructure`, `Data`, Razor end-user `Pages` |
| `src/AbsoluteSinere.Admin` | Angular admin portal (builds into `Server/wwwroot/admin`) |
| `tests/AbsoluteSinere.Tests` | MSTest unit + integration tests (SQL Server test DB) |
| `docs/` | Requirements, brand, ADRs, admin API contract, conformance matrix, operations guide |

## Quick start (development)

Prerequisites: .NET SDK 10.0.4xx, Node 24 + npm (admin UI only), SQL Server with Windows authentication.

```powershell
dotnet user-secrets set "Sinere:Pepper" "$([Convert]::ToBase64String((1..32 | ForEach-Object { Get-Random -Max 256 })))" --project src/AbsoluteSinere.Server
```

```powershell
dotnet dev-certs https --trust
```

```powershell
dotnet run --project src/AbsoluteSinere.Server -- bootstrap-admin --username admin
```

```powershell
dotnet run --project src/AbsoluteSinere.Server --launch-profile https
```

1. `user-secrets` puts a dev pepper in user secrets, never in the repo.
2. `bootstrap-admin` applies migrations and creates the break-glass admin. It prompts for a password of at least 14 characters.
3. `run` starts the server. Open https://localhost:5001/login, then https://localhost:5001/admin/.

`appsettings.Development.json` points to `Server=TETRUS0023;Database=AbsoluteSinereDevDb` with Windows authentication.

Build the admin portal (`npm run build` writes into the server's `wwwroot/admin`):

```powershell
cd src/AbsoluteSinere.Admin; npm ci; npm run build
```

## Tests

```powershell
dotnet test tests/AbsoluteSinere.Tests
```

The integration tests create and recreate the database `AbsoluteSinereTestDb` on `TETRUS0023`. Override it with the `SINERE_TEST_CONNECTION` environment variable. The tests cover:

- full OIDC flows, refresh rotation and reuse detection, and device code
- QR login, decoded with an independent test QR decoder
- SAML (38 cases, including XML attacks)
- self-federation end to end
- the admin API and API keys

## Integrating applications

| Need | Use |
|---|---|
| Web app / SPA sign-in | OIDC authorization code + PKCE. Discovery: `{issuer}/.well-known/openid-configuration` |
| Protect an API | Validate JWTs: issuer, audience (the API application's audience), RS256 via JWKS, `typ=at+jwt`. In ASP.NET Core: `AddJwtBearer(o => { o.Authority = issuer; o.Audience = "<api audience>"; })` |
| Service-to-service | `client_credentials` with a confidential client and resource scopes |
| CLI / TV | Device authorization grant: `POST /connect/deviceauthorization`, show `user_code` + QR of `verification_uri_complete` |
| SAML SP | Import SP metadata in Admin -> SAML. IdP metadata: `{issuer}/saml/metadata` |
| API keys at a gateway | `POST /api/apikeys/introspect` (form `key=`), authenticated with a client-credentials token holding `sinere.apikeys.introspect` |

## Security notes

- PKCE S256 is mandatory for every authorization-code client. Implicit and password grants are not implemented.
- Secrets, codes, refresh tokens, device codes, QR references and API keys are stored only as HMAC-SHA256 verifiers, keyed with the server pepper.
- Single-use artifacts are redeemed with conditional `UPDATE`s, so they stay safe across multiple instances.
- Access tokens are self-contained JWTs (10 minutes by default). Revocation and role changes take effect when they expire.
- Production requires an encrypted Data Protection key ring (`Sinere:DataProtectionCertificateThumbprint`) and configured `Sinere:KnownProxies` behind a proxy.
- Internal security review and fixes: [docs/security-review-2026-11-21.md](docs/security-review-2026-11-21.md).
- Operational procedures (keys, backup, rotation, outages) are in [docs/operations.md](docs/operations.md).
