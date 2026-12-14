# syntax=docker/dockerfile:1
#
# Build from the repo root:  docker build -f server/Dockerfile -t wp-audit-api .
#
# Node 22 slim, pinned by major tag. RELEASE STEP: replace the tag with
# node:22-slim@sha256:<digest> (resolve it with `docker buildx imagetools inspect node:22-slim`)
# so a rebuild cannot silently pick up a different base image.

# ---- build stage: compilers live here and nowhere else -------------------------------------
FROM node:22-slim AS build
RUN apt-get update \
 && apt-get install -y --no-install-recommends python3 make g++ \
 && rm -rf /var/lib/apt/lists/*
# Must match "packageManager" in the root package.json.
RUN corepack enable && corepack prepare pnpm@12.29.0 --activate
WORKDIR /app

# Manifests first so the dependency layer is cached. The cli manifest is only here because the
# lockfile covers every workspace package; the cli itself is not built or shipped.
COPY package.json pnpm-lock.yaml pnpm-workspace.yaml tsconfig.base.json ./
COPY packages/core/package.json packages/core/
COPY packages/cli/package.json packages/cli/
COPY packages/api/package.json packages/api/
RUN pnpm install --frozen-lockfile --filter "@absoftware/wp-audit-api..."

COPY packages/core packages/core
COPY packages/api packages/api
RUN pnpm --filter @absoftware/wp-audit-core build \
 && pnpm --filter @absoftware/wp-audit-api build
# Drop dev dependencies from node_modules (better-sqlite3 stays, already compiled).
RUN pnpm install --frozen-lockfile --prod --filter "@absoftware/wp-audit-api..."

# ---- runtime stage: no compilers, no package manager use, no secrets -----------------------
FROM node:22-slim AS runtime
ENV NODE_ENV=production
WORKDIR /app
# Same relative layout as the build stage, so pnpm's workspace symlinks keep resolving.
COPY --from=build /app/package.json /app/pnpm-workspace.yaml ./
COPY --from=build /app/node_modules ./node_modules
COPY --from=build /app/packages/core/package.json ./packages/core/package.json
COPY --from=build /app/packages/core/dist ./packages/core/dist
COPY --from=build /app/packages/core/node_modules ./packages/core/node_modules
COPY --from=build /app/packages/api/package.json ./packages/api/package.json
COPY --from=build /app/packages/api/dist ./packages/api/dist
COPY --from=build /app/packages/api/node_modules ./packages/api/node_modules

# The data volume is mounted at /data (see compose.yaml); the root filesystem can be read-only.
RUN groupadd --system --gid 10001 app \
 && useradd --system --uid 10001 --gid app --no-create-home --shell /usr/sbin/nologin app \
 && mkdir /data && chown app:app /data && chmod 0700 /data
USER 10001:10001

# Node's own fetch, so the image needs no curl. Fails (exit 1) on a non-2xx answer, which the
# service gives when the vulnerability snapshot is over 3 days old.
HEALTHCHECK --interval=30s --timeout=5s --start-period=20s --retries=3 \
  CMD ["node", "-e", "fetch('http://127.0.0.1:'+(process.env.PORT||8080)+'/healthz').then(r=>process.exit(r.ok?0:1),()=>process.exit(1))"]

EXPOSE 8080
CMD ["node","packages/api/dist/main.js"]
