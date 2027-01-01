/**
 * Chain signer resolution: server chains use the pinned server audit key;
 * sensor chains use `sensor-<key-fingerprint16>-<machine-hash12>` and a
 * matching pinned sensor public key. Signer class controls which write token
 * is accepted for mutations.
 */
import type { CollectorConfig, CollectorSensorKey } from './config.js';

export const SENSOR_CHAIN_RE = /^sensor-([0-9a-f]{16})-[0-9a-f]{12}$/;

export interface ChainSigner {
  kind: 'server' | 'sensor';
  fingerprint: string;
  publicKey: Uint8Array;
}

export function resolveChainSigner(config: CollectorConfig, chainId: string): ChainSigner | null {
  if (chainId.startsWith('sensor-')) {
    const match = SENSOR_CHAIN_RE.exec(chainId);
    if (!match) return null;
    const fingerprint = match[1]!;
    const key: CollectorSensorKey | undefined = config.sensorPublicKeys.find((k) => k.fingerprint === fingerprint);
    if (!key) return null;
    return { kind: 'sensor', fingerprint: key.fingerprint, publicKey: key.publicKey };
  }
  return { kind: 'server', fingerprint: config.serverKeyFingerprint, publicKey: config.serverPublicKey };
}

/**
 * Resolve the signer for an envelope/checkpoint using the fingerprint carried
 * in the artifact. Server chains may rotate keys while old and new public keys
 * are pinned; sensor chains bind their key fingerprint in the chain id.
 */
export function resolveArtifactSigner(
  config: CollectorConfig,
  chainId: string,
  artifactFingerprint: string | undefined,
): ChainSigner | null {
  if (chainId.startsWith('sensor-')) {
    const signer = resolveChainSigner(config, chainId);
    if (!signer || !artifactFingerprint || signer.fingerprint !== artifactFingerprint) return null;
    return signer;
  }
  if (!artifactFingerprint) return null;
  const key = config.serverPublicKeys.find((k) => k.fingerprint === artifactFingerprint);
  if (!key) return null;
  return { kind: 'server', fingerprint: key.fingerprint, publicKey: key.publicKey };
}

export function resolveServerKey(
  config: CollectorConfig,
  fingerprint: string | undefined,
): ChainSigner | null {
  if (!fingerprint) return null;
  const key = config.serverPublicKeys.find((k) => k.fingerprint === fingerprint);
  if (!key) return null;
  return { kind: 'server', fingerprint: key.fingerprint, publicKey: key.publicKey };
}

export function resolveVerifySigner(
  chainId: string,
  serverPublicKey: Uint8Array | undefined,
  sensorPublicKeys: Uint8Array[] | undefined,
  fingerprintOf: (key: Uint8Array) => string,
): { publicKey?: Uint8Array; error?: string } {
  if (chainId.startsWith('sensor-')) {
    const match = SENSOR_CHAIN_RE.exec(chainId);
    if (!match) return { error: 'invalid sensor chain id format' };
    const keys = sensorPublicKeys ?? [];
    const key = keys.find((k) => fingerprintOf(k) === match[1]);
    if (!key) return { error: `sensor signing public key not provided for chain ${chainId}` };
    return { publicKey: key };
  }
  return { publicKey: serverPublicKey };
}
