/**
 * Sparkline — dependency-free inline SVG trend (plan K). Points are
 * {day, value}; the series is normalized to its own max. No chart
 * library: the bundle stays small and auditable.
 */
import type { ReactNode } from 'react';

export interface SparkPoint {
  day: string;
  value: number;
}

export function Sparkline({ title, points, color = 'var(--accent)' }: { title: string; points: SparkPoint[]; color?: string }): ReactNode {
  const W = 220;
  const H = 48;
  if (points.length === 0) {
    return (
      <div className="spark">
        <span className="muted">{title}</span>
        <div className="muted" style={{ height: H, display: 'flex', alignItems: 'center' }}>no data in window</div>
      </div>
    );
  }
  const max = Math.max(...points.map((p) => p.value), 1);
  const step = points.length > 1 ? W / (points.length - 1) : W;
  const coords = points.map((p, i) => [i * step, H - 4 - (p.value / max) * (H - 8)] as const);
  const line = coords.map(([x, y], i) => `${i === 0 ? 'M' : 'L'}${x.toFixed(1)},${y.toFixed(1)}`).join(' ');
  const area = `${line} L${((points.length - 1) * step).toFixed(1)},${H} L0,${H} Z`;
  const total = points.reduce((n, p) => n + p.value, 0);
  const last = points[points.length - 1]!;
  return (
    <div className="spark">
      <span className="muted">{title} · {total.toLocaleString()} total · last {last.day}: {last.value.toLocaleString()}</span>
      <svg width={W} height={H} role="img" aria-label={`${title} trend`}>
        <path d={area} fill={color} opacity={0.15} />
        <path d={line} fill="none" stroke={color} strokeWidth={1.5} />
        <circle cx={coords[coords.length - 1]![0]} cy={coords[coords.length - 1]![1]} r={2.5} fill={color} />
      </svg>
    </div>
  );
}
