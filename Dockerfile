# Microsoft base images only. For production, pin the images by digest (docker buildx imagetools inspect <image>) in your registry mirror.
# Build the Angular admin portal first (it is emitted into src/AbsoluteSinere.Server/wwwroot/admin):
#   cd src/AbsoluteSinere.Admin && npm ci && npm run build
FROM mcr.microsoft.com/dotnet/sdk:10.0 AS build
WORKDIR /src
COPY global.json AbsoluteSinere.slnx ./
COPY src/AbsoluteSinere.Server/AbsoluteSinere.Server.csproj src/AbsoluteSinere.Server/
RUN dotnet restore src/AbsoluteSinere.Server/AbsoluteSinere.Server.csproj
COPY src/AbsoluteSinere.Server/ src/AbsoluteSinere.Server/
# Fail fast when the admin portal was not built before the image (see header).
RUN test -f src/AbsoluteSinere.Server/wwwroot/admin/index.html || (echo "Build the admin portal first: cd src/AbsoluteSinere.Admin && npm ci && npm run build" && exit 1)
RUN dotnet publish src/AbsoluteSinere.Server/AbsoluteSinere.Server.csproj -c Release -o /app --no-restore /p:UseAppHost=false

FROM mcr.microsoft.com/dotnet/aspnet:10.0 AS runtime
WORKDIR /app
COPY --from=build /app .
ENV ASPNETCORE_URLS=http://+:8080 \
    ASPNETCORE_ENVIRONMENT=Production \
    DOTNET_RUNNING_IN_CONTAINER=true
EXPOSE 8080
USER $APP_UID
# TLS terminates at a trusted reverse proxy: set Sinere__KnownProxies so X-Forwarded-Proto is honoured (secure cookies, HTTPS redirect).
# Probe /health/live and /health/ready from the orchestrator.
ENTRYPOINT ["dotnet", "AbsoluteSinere.Server.dll"]
