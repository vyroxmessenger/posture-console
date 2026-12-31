export const SEVERITIES = ['critical', 'high', 'medium', 'low']

export function SeverityBadge({ value }) {
  return <span className={`sev sev-${value}`}>{value}</span>
}

export function StatusPill({ value }) {
  return <span className={`status status-${value}`}>{value}</span>
}

export function ScoreRing({ score, size = 132, label }) {
  const pct = Math.max(0, Math.min(100, score ?? 0))
  const r = (size - 16) / 2
  const c = 2 * Math.PI * r
  const dash = (pct / 100) * c
  const tone = pct >= 80 ? 'var(--ok)' : pct >= 55 ? 'var(--med)' : 'var(--crit)'
  return (
    <div className="score-ring" style={{ width: size, height: size }}>
      <svg width={size} height={size}>
        <circle cx={size / 2} cy={size / 2} r={r} stroke="var(--line)" strokeWidth="10" fill="none" />
        <circle
          cx={size / 2}
          cy={size / 2}
          r={r}
          stroke={tone}
          strokeWidth="10"
          fill="none"
          strokeDasharray={`${dash} ${c}`}
          strokeLinecap="round"
          transform={`rotate(-90 ${size / 2} ${size / 2})`}
        />
      </svg>
      <div className="score-ring-text">
        <strong style={{ color: tone }}>{score ?? '--'}</strong>
        <span>{label || 'posture score'}</span>
      </div>
    </div>
  )
}

export function StatCard({ label, value, tone, hint }) {
  return (
    <div className={`stat ${tone ? `stat-${tone}` : ''}`}>
      <div className="stat-value">{value}</div>
      <div className="stat-label">{label}</div>
      {hint ? <div className="stat-hint">{hint}</div> : null}
    </div>
  )
}

export function Bars({ items, tone = 'var(--accent)', max }) {
  const top = max || Math.max(1, ...items.map((i) => i.count ?? i.value ?? 0))
  return (
    <div className="bars">
      {items.map((i) => {
        const v = i.count ?? i.value ?? 0
        return (
          <div className="bar-row" key={i.name || i.label}>
            <div className="bar-label" title={i.name || i.label}>{i.name || i.label}</div>
            <div className="bar-track">
              <div className="bar-fill" style={{ width: `${Math.round((v / top) * 100)}%`, background: i.color || tone }} />
            </div>
            <div className="bar-value">{v}</div>
          </div>
        )
      })}
      {items.length === 0 && <div className="muted small">Nothing to show yet.</div>}
    </div>
  )
}

export function Sparkline({ points, width = 260, height = 56 }) {
  if (!points || points.length === 0) return <div className="muted small">No scans yet.</div>
  const values = points.map((p) => (p.score == null ? 0 : p.score))
  const step = values.length > 1 ? width / (values.length - 1) : width
  const path = values
    .map((v, idx) => `${idx === 0 ? 'M' : 'L'} ${idx * step} ${height - (v / 100) * (height - 8) - 4}`)
    .join(' ')
  return (
    <svg width={width} height={height} className="sparkline">
      <path d={path} fill="none" stroke="var(--accent)" strokeWidth="2" strokeLinejoin="round" />
      {values.map((v, idx) => (
        <circle key={idx} cx={idx * step} cy={height - (v / 100) * (height - 8) - 4} r="2.5" fill="var(--accent)" />
      ))}
    </svg>
  )
}

export function Empty({ children }) {
  return <div className="empty">{children}</div>
}

export function when(value) {
  if (!value) return '--'
  const d = new Date(value.endsWith('Z') ? value : value + 'Z')
  if (Number.isNaN(d.getTime())) return value
  return d.toLocaleString(undefined, { day: '2-digit', month: 'short', hour: '2-digit', minute: '2-digit' })
}
