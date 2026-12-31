# syntax=docker/dockerfile:1

# Aperture server + dashboard image.
# Build from repository root: docker build -t aperture-server .
FROM node:22-bookworm-slim AS build
WORKDIR /app

COPY server/package.json server/package-lock.json ./server/
RUN npm ci --prefix server

COPY web/package.json web/package-lock.json ./web/
RUN npm ci --prefix web

COPY server/ ./server/
COPY web/ ./web/
RUN npm run build --prefix server && npm run build --prefix web
RUN npm prune --prefix server --omit=dev

# Standalone append-only audit collector image target (docker build --target collector).
# No Postgres/dashboard env is required; the runtime process never imports the DB client.
FROM node:22-bookworm-slim AS collector
ARG APERTURE_UID=1000
ARG APERTURE_GID=1000
ENV NODE_ENV=production \
    APERTURE_COLLECTOR_LISTEN=127.0.0.1:8789
WORKDIR /app/server

COPY --from=build --chown=node:node /app/server/package.json /app/server/package-lock.json ./
COPY --from=build --chown=node:node /app/server/node_modules ./node_modules
COPY --from=build --chown=node:node /app/server/dist ./dist
RUN mkdir -p /var/lib/aperture-collector && \
    chown ${APERTURE_UID}:${APERTURE_GID} /var/lib/aperture-collector && \
    chmod 700 /var/lib/aperture-collector

USER ${APERTURE_UID}:${APERTURE_GID}
EXPOSE 8789
HEALTHCHECK --interval=10s --timeout=5s --start-period=10s --retries=6 \
  CMD node -e "fetch('http://127.0.0.1:8789/healthz').then(r=>{if(!r.ok)process.exit(1)}).catch(()=>process.exit(1))"
CMD ["node", "dist/collector/main.js", "serve"]

FROM node:22-bookworm-slim AS runtime
ENV NODE_ENV=production \
    APERTURE_PORT=8788
WORKDIR /app/server

COPY --from=build --chown=node:node /app/server/package.json /app/server/package-lock.json ./
COPY --from=build --chown=node:node /app/server/node_modules ./node_modules
COPY --from=build --chown=node:node /app/server/dist ./dist
COPY --from=build --chown=node:node /app/web/dist ../web/dist

USER node
EXPOSE 8788
HEALTHCHECK --interval=10s --timeout=5s --start-period=20s --retries=6 \
  CMD node -e "fetch('http://127.0.0.1:8788/readyz').then(r=>{if(!r.ok)process.exit(1)}).catch(()=>process.exit(1))"
CMD ["node", "dist/serve.js"]
