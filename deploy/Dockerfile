# syntax=docker/dockerfile:1
#
# AuthHoc container image.
# Build context is the repository root (see /.dockerignore):
#
#   docker build -f deploy/Dockerfile -t authhoc .
#
# Three stages: Tailwind CSS (node) -> dotnet publish (sdk) -> runtime (aspnet, non-root).
# No Node at runtime; the SDK stage skips the MSBuild Tailwind target and takes the CSS from stage 1.
#
# Multi-arch: the node and sdk stages run on the build machine's own platform and publish for the target's
# architecture, so `docker buildx build --platform linux/amd64,linux/arm64` emulates nothing but the final COPY.
# VERSION stamps the assembly (the release workflow passes the tag without its "v").

ARG VERSION=0.0.0-dev

# ---- stage 1: Tailwind CSS -------------------------------------------------
FROM --platform=$BUILDPLATFORM node:24-alpine AS css
WORKDIR /src
COPY src/AuthHoc/package.json src/AuthHoc/package-lock.json ./
RUN npm ci --no-audit --no-fund
# Styles/app.css declares @source "../Pages", so keep the two side by side.
COPY src/AuthHoc/Styles/ Styles/
COPY src/AuthHoc/Pages/ Pages/
RUN npx @tailwindcss/cli -i Styles/app.css -o app.css --minify

# ---- stage 2: publish --------------------------------------------------------
FROM --platform=$BUILDPLATFORM mcr.microsoft.com/dotnet/sdk:11.0 AS build
ARG TARGETARCH
ARG VERSION
WORKDIR /repo
# Restore first so package downloads are cached independently of source edits.
COPY Directory.Build.props Directory.Packages.props ./
COPY src/AuthHoc/AuthHoc.csproj src/AuthHoc/
RUN dotnet restore src/AuthHoc -a $TARGETARCH
COPY src/ src/
COPY --from=css /src/app.css src/AuthHoc/wwwroot/css/app.css
RUN dotnet publish src/AuthHoc -c Release -a $TARGETARCH --no-restore -o /app \
      -p:SkipTailwind=true -p:Version=$VERSION

# ---- stage 3: runtime --------------------------------------------------------
FROM mcr.microsoft.com/dotnet/aspnet:10.0 AS runtime
WORKDIR /app
COPY --from=build /app .

# Data-protection keys (wrap signing keys + TOTP secrets) live in the app user's profile.
# Pre-create the directory so a named volume mounted there inherits app's ownership.
RUN mkdir -p /home/app/.aspnet/DataProtection-Keys && chown -R app:app /home/app/.aspnet

# Listening port comes from the base image (ASPNETCORE_HTTP_PORTS=8080).
EXPOSE 8080
USER app

# The aspnet image ships no curl/wget; bash's /dev/tcp is enough for a plain HTTP probe.
HEALTHCHECK --interval=30s --timeout=5s --start-period=10s \
  CMD ["/bin/bash", "-c", "exec 3<>/dev/tcp/127.0.0.1/8080 && printf 'GET /.well-known/openid-configuration HTTP/1.0\\r\\nHost: localhost\\r\\n\\r\\n' >&3 && head -c 15 <&3 | grep -q ' 200'"]

ENTRYPOINT ["dotnet", "AuthHoc.dll"]
