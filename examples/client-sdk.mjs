#!/usr/bin/env node
// Usage:
//   npm --prefix client run build
//   APERTURE_SERVER_URL=http://127.0.0.1:8788 APERTURE_TOKEN=<token> \
//     node examples/client-sdk.mjs

try {
  const { ApertureClient } = await import('../client/dist/index.js')
  const client = new ApertureClient()

  const health = await client.health()
  console.log(`server: ${health.ok ? 'ok' : 'unhealthy'} (${health.persistence})`)

  const stats = await client.stats()
  console.log(`sessions=${stats.sessions} actions=${stats.actions} machines=${stats.machines}`)

  const { sessions } = await client.sessions({ limit: 5 })
  for (const session of sessions) {
    const id = session.externalSessionId ?? session.sessionId ?? 'unknown'
    const tool = session.toolSlug ?? session.attribution?.toolSlug ?? ''
    const started = session.startedAt ?? ''
    console.log([id, tool, started].filter(Boolean).join(' '))
  }
} catch (error) {
  if (error && error.code === 'ERR_MODULE_NOT_FOUND') {
    console.error('Build the SDK first: npm --prefix client run build')
  } else {
    console.error(`Aperture client example failed: ${error instanceof Error ? error.message : String(error)}`)
  }
  process.exitCode = 1
}
