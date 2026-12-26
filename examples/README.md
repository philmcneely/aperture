# Aperture usage examples

Runnable examples for the local demo, the offline sensor, and the TypeScript
client SDK. Run them from the repository root.

## Full local demo

Requires Docker with Compose v2. This generates local credentials in
`.secrets/`, builds and starts the server + dashboard, and seeds a synthetic
fleet:

```bash
./scripts/quickstart.sh --no-open
# open http://127.0.0.1:8788/app with the dashboard token printed by the script
```

## Offline forensic scan (no server)

`examples/local-scan.sh` builds the static Go sensor in a temporary directory
and runs an observe-only findings scan over local agent transcripts. It
requires Go 1.27.5; the first build may download the Go toolchain or module
dependencies, but the scan itself does not send anything off the machine:

```bash
./examples/local-scan.sh
# or pass extra scan flags through:
./examples/local-scan.sh --json
```

Equivalent npm script from the repository root:

```bash
npm run example:scan
```

## Client SDK

`examples/client-sdk.mjs` uses `@aperture/client` to print server health,
fleet totals, and up to five recent sessions. Build the SDK and point it at a
running server:

```bash
npm --prefix client run build
APERTURE_SERVER_URL=http://127.0.0.1:8788 \
APERTURE_TOKEN=<sensor-or-dashboard-token> \
  node examples/client-sdk.mjs
```

The client also reads `APERTURE_SERVER_URL` and `APERTURE_TOKEN` from the
environment or `~/.aperture/config.json`, matching the sensor CLI.

Equivalent npm script:

```bash
APERTURE_SERVER_URL=http://127.0.0.1:8788 APERTURE_TOKEN=<token> npm run example:client
```

## Root helper commands

The root `package.json` is a private repository manifest that dispatches to
the Go sensor and the `server/`, `web/`, and `client/` packages:

```bash
npm run sensor:test
npm run server:typecheck
npm run web:test
npm run client:check:openapi
npm run check                 # PQC audit + cross-language interop
```
