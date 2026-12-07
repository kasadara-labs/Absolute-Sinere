# Microsoft base images only. The release workflow (.github/workflows/release.yml) records the pushed image digest;
# deploy by digest (image@sha256:...) rather than by tag.
# Build the Angular admin portal first (it is emitted into src/AbsoluteSinere.Server/wwwroot/admin):
#   cd src/AbsoluteSinere.Admin && npm ci && npm run build
FROM mcr.microsoft.com/dotnet/sdk:10.0 AS build
ARG VERSION=0.0.0-local
WORKDIR /src
COPY global.json AbsoluteSinere.slnx ./
COPY src/AbsoluteSinere.Server/AbsoluteSinere.Server.csproj src/AbsoluteSinere.Server/
RUN dotnet restore src/AbsoluteSinere.Server/AbsoluteSinere.Server.csproj
COPY src/AbsoluteSinere.Server/ src/AbsoluteSinere.Server/
# Fail fast when the admin portal was not built before the image (see header).
RUN test -f src/AbsoluteSinere.Server/wwwroot/admin/index.html || (echo "Build the admin portal first: cd src/AbsoluteSinere.Admin && npm ci && npm run build" && exit 1)
RUN dotnet publish src/AbsoluteSinere.Server/AbsoluteSinere.Server.csproj -c Release -o /app --no-restore /p:UseAppHost=false /p:Version=${VERSION}

FROM mcr.microsoft.com/dotnet/aspnet:10.0 AS runtime
ARG VERSION=0.0.0-local
LABEL org.opencontainers.image.title="AbsoluteSinere" \
      org.opencontainers.image.description="Self-hosted identity provider (OAuth 2.0, OpenID Connect, SAML 2.0)" \
      org.opencontainers.image.version="${VERSION}" \
      org.opencontainers.image.source="https://github.com/kasadara-labs/Absolute-Sinere"
WORKDIR /app
COPY --from=build /app .
ENV ASPNETCORE_URLS=http://+:8080 \
    ASPNETCORE_ENVIRONMENT=Production \
    DOTNET_RUNNING_IN_CONTAINER=true
EXPOSE 8080
USER $APP_UID
# TLS terminates at a trusted reverse proxy or ingress: set Sinere__KnownProxies so X-Forwarded-Proto is honoured.
# Probe /health/live (liveness) and /health/ready (readiness, checks the database) from the orchestrator.
# One-off commands use the same image: docker run --rm <image> migrate
ENTRYPOINT ["dotnet", "AbsoluteSinere.Server.dll"]
