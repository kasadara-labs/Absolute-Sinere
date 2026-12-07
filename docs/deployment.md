# Deployment guide

AbsoluteSinere ships as one artifact in two forms, both built by `.github/workflows/release.yml` from a `vX.Y.Z` tag on `main`:

| Form | Where | Use for |
|---|---|---|
| Container image | `ghcr.io/kasadara-labs/absolute-sinere:<version>` (digest in the release notes) | Docker, Azure Container Apps, Kubernetes, Linux App Service (container) |
| Zip package | GitHub release asset `absolutesinere-<version>.zip` + `.sha256` | IIS on Windows, Azure App Service (code) |

Configuration keys are described in [operations.md](operations.md). In environment variables, `:` becomes `__` (for example `Sinere__Email__Password`), and array items are numbered (`Sinere__KnownNetworks__0`).

## 1. Release checklist

1. Merge the release PR into `main`. CI must be green.
2. Tag and push: `git tag -a v1.0.0 -m "AbsoluteSinere 1.0.0"` then `git push origin v1.0.0`. The release workflow re-runs CI, then publishes the image and the zip.
3. Back up the production database (migrations are forward-only; the backup is the rollback path for the schema).
4. Run the migration once with the new version (`migrate`), before starting the new version anywhere.
5. Deploy the new version (below). First deployment only: run `bootstrap-admin` once, then seal that account.
6. Smoke test (section 8).

## 2. Production configuration and secrets

| Setting | Secret? | Notes |
|---|---|---|
| `ConnectionStrings__Sinere` | yes | SQL Server. Use a trusted certificate (`TrustServerCertificate=false`). Least privilege: the runtime login needs read/write on the `sinere` schema; `migrate` needs DDL rights (run it with a separate login if your policy requires). |
| `Sinere__Issuer` | no | Public HTTPS base URL, no trailing slash. Never change it after go-live. |
| `Sinere__Pepper` | **yes** | Base64 of 32+ random bytes. Generate once: `[Convert]::ToBase64String([Security.Cryptography.RandomNumberGenerator]::GetBytes(32))`. Losing or changing it invalidates every stored secret verifier. |
| Key-ring protection | **yes** | `Sinere__DataProtectionCertificatePath` + `Sinere__DataProtectionCertificatePassword` (containers, Linux) or `Sinere__DataProtectionCertificateThumbprint` (Windows, `LocalMachine\My`). Same certificate on every instance. Back it up with the database backups. |
| Proxy trust | no | `Sinere__KnownProxies__0` (fixed IP) or `Sinere__KnownNetworks__0` (CIDR), or `Sinere__NoReverseProxy=true` when the app terminates TLS itself. |
| `Sinere__Email__*` | password is | See the Email section of operations.md. Verify with `send-test-email --to <address>`. |
| `ASPNETCORE_ENVIRONMENT` | no | `Production` (the image default). Never `Development` in production. |

Keep secrets in the platform secret store (Key Vault, Kubernetes secrets, Container Apps secrets) and never in `appsettings.json` or source control.

## 3. Docker

```bash
# Pull by digest (from the release notes).
IMAGE=ghcr.io/kasadara-labs/absolute-sinere@sha256:<digest>

# prod.env holds the settings above, one KEY=value per line (chmod 600, never committed).
# The Data Protection certificate is mounted read-only.
docker run --rm --env-file prod.env -v /srv/sinere/dataprotection.pfx:/run/secrets/dataprotection.pfx:ro \
  -e Sinere__DataProtectionCertificatePath=/run/secrets/dataprotection.pfx "$IMAGE" migrate

docker run -d --name absolutesinere --restart unless-stopped -p 127.0.0.1:8080:8080 \
  --env-file prod.env -v /srv/sinere/dataprotection.pfx:/run/secrets/dataprotection.pfx:ro \
  -e Sinere__DataProtectionCertificatePath=/run/secrets/dataprotection.pfx \
  --read-only --tmpfs /tmp --cap-drop ALL --security-opt no-new-privileges "$IMAGE"
```

The container listens on HTTP 8080 as a non-root user. Put a TLS reverse proxy (nginx, Traefik, Azure Front Door, a load balancer) in front, and set `Sinere__KnownProxies__0` to the proxy's address as seen by the container (for a proxy on the same Docker network, its container IP or the network CIDR via `KnownNetworks`). First deployment: `docker run --rm -it ... "$IMAGE" bootstrap-admin --username admin`.

## 4. IIS on Windows

1. Install the **ASP.NET Core 10 Hosting Bundle** on the server, then restart IIS (`iisreset`).
2. Verify the zip: `(Get-FileHash absolutesinere-1.0.0.zip -Algorithm SHA256).Hash` must match the `.sha256` asset. Extract to `C:\inetpub\absolutesinere`.
3. Application pool: **No Managed Code**, identity `ApplicationPoolIdentity` (or a dedicated domain account for Windows authentication to SQL Server). Grant it read access to the folder, and read access to the Data Protection certificate's private key (certlm.msc > certificate > All Tasks > Manage Private Keys).
4. Site: HTTPS binding with your certificate on the issuer host name; no HTTP binding (or redirect only).
5. Settings: set environment variables for the app pool, not in files inside the site folder:

```powershell
Import-Module WebAdministration
$pool = 'AbsoluteSinere'
$vars = @{ 'Sinere__Issuer' = 'https://login.example.com'; 'Sinere__NoReverseProxy' = 'true';
           'Sinere__DataProtectionCertificateThumbprint' = '<thumbprint>' }
foreach ($k in $vars.Keys) {
  Add-WebConfigurationProperty -PSPath 'MACHINE/WEBROOT/APPHOST' -Filter "system.applicationHost/applicationPools/add[@name='$pool']/environmentVariables" -Name '.' -Value @{ name = $k; value = $vars[$k] }
}
```

   Set the secrets (`Sinere__Pepper`, `ConnectionStrings__Sinere`, `Sinere__Email__Password`) the same way; the values are stored in `applicationHost.config`, readable by administrators only. IIS terminates TLS in-process, so `Sinere__NoReverseProxy=true` is correct unless another proxy sits in front.
6. Migrate from the site folder, as an account with DDL rights and the same environment variables: `dotnet AbsoluteSinere.Server.dll migrate`.
7. Upgrades: drop `app_offline.htm` into the folder (stops the app), copy the new files, run `migrate`, delete `app_offline.htm`.

## 5. Azure App Service

Use a **Linux** plan: certificates uploaded to App Service are then available as files, which the key-ring option reads directly. (On Windows plans they load into the CurrentUser store, which the thumbprint option does not read.)

- **Code deploy:** `az webapp deploy --resource-group <rg> --name <app> --src-path absolutesinere-1.0.0.zip --type zip` (runtime stack: .NET 10).
- **Container deploy:** set the image to `ghcr.io/kasadara-labs/absolute-sinere@sha256:<digest>` and `WEBSITES_PORT=8080`.
- **Settings:** App settings with Key Vault references for secrets, for example `Sinere__Pepper=@Microsoft.KeyVault(SecretUri=https://<vault>.vault.azure.net/secrets/sinere-pepper/)`, using the app's managed identity.
- **Key ring:** upload the PFX (TLS/SSL settings > Private key certificates), set `WEBSITE_LOAD_CERTIFICATES=<thumbprint>` and `Sinere__DataProtectionCertificatePath=/var/ssl/private/<thumbprint>.p12` (no password needed for this file).
- **Proxy trust:** the app is reachable only through the App Service front ends, whose addresses are not fixed, so trust all forwarders: `Sinere__KnownNetworks__0=0.0.0.0/0` and `Sinere__KnownNetworks__1=::/0`. Do this only while the app has no other inbound path (no public IP of its own, access restrictions in place).
- **Migrate:** run once per release from the SSH console (`dotnet /home/site/wwwroot/AbsoluteSinere.Server.dll migrate`) or from a deployment slot before swapping.
- **Health:** Health check path `/health/ready`. Turn on "HTTPS only" and set minimum TLS 1.2.

## 6. Azure Container Apps

```bash
az containerapp create -g <rg> -n absolutesinere --environment <env> \
  --image ghcr.io/kasadara-labs/absolute-sinere@sha256:<digest> \
  --ingress external --target-port 8080 --min-replicas 2 \
  --secrets pepper=keyvaultref:<secret uri>,identityref:<identity> sql=keyvaultref:<secret uri>,identityref:<identity> \
            smtp=keyvaultref:<secret uri>,identityref:<identity> dppfx=keyvaultref:<secret uri>,identityref:<identity> \
  --env-vars Sinere__Pepper=secretref:pepper ConnectionStrings__Sinere=secretref:sql Sinere__Email__Password=secretref:smtp \
             Sinere__Issuer=https://login.example.com Sinere__KnownNetworks__0=<environment infrastructure subnet CIDR> \
             Sinere__DataProtectionCertificatePath=/mnt/secrets/dppfx Sinere__DataProtectionCertificatePassword=secretref:<pfx password secret>
```

- Mount the secrets as a volume at `/mnt/secrets` (secret volume) so the PFX is available as a file; store the PFX in Key Vault as a base64 secret.
- Add health probes: readiness `/health/ready`, liveness `/health/live`, port 8080.
- Migrate with a Container Apps **job** using the same image and settings and the argument `migrate`, run before updating the app's image.
- Bind the custom domain and managed certificate to the issuer host name.

## 7. Kubernetes

[deploy/kubernetes/absolutesinere.yaml](../deploy/kubernetes/absolutesinere.yaml) contains the ConfigMap, a migration Job, the Deployment (two replicas, non-root, read-only root filesystem, probes), Service and Ingress. Create the two secrets with the commands at the top of the file, replace the `<...>` placeholders, then for every release: apply the Job with the new digest, wait for it (`kubectl wait --for=condition=complete job/<name>`), then update the Deployment image. Set `Sinere__KnownNetworks__0` to the ingress controller's pod CIDR.

## 8. Smoke test after every deployment

| Check | Expected |
|---|---|
| `GET /health/ready` | 200 (database reachable) |
| `GET /.well-known/openid-configuration` | `issuer` equals `Sinere__Issuer` exactly |
| `GET /.well-known/jwks.json` (from discovery `jwks_uri`) | at least one key |
| Sign in at `/admin/` | admin portal loads; the dashboard shows no errors |
| `send-test-email --to <address>` (one-off container or console) | message arrives |
| Sign-in from one relying-party application | round trip succeeds |

## 9. Rollback

Redeploy the previous image digest or zip. If the release added migrations (1.0.0: `EmailOutbox` adds one table and is backward compatible), the previous version keeps working against the newer schema; restore the database backup only if a migration damaged data.
