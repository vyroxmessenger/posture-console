import { useEffect, useMemo, useState } from 'react'
import { api } from '../api'
import { SEVERITIES, SeverityBadge, StatusPill, when } from '../components/ui'
import { useAuth } from '../auth'

export default function Findings() {
  const { can, meta } = useAuth()
  const [rows, setRows] = useState([])
  const [accounts, setAccounts] = useState([])
  const [checks, setChecks] = useState([])
  const [filters, setFilters] = useState({ severity: '', status: 'open', account_id: '', check_id: '', q: '' })
  const [selected, setSelected] = useState(null)
  const [error, setError] = useState('')
  const [busy, setBusy] = useState(false)

  useEffect(() => {
    api('/accounts').then(setAccounts).catch(() => {})
    api('/meta').then((m) => setChecks(m.checks || [])).catch(() => {})
  }, [])

  useEffect(() => {
    const qs = new URLSearchParams()
    Object.entries(filters).forEach(([k, v]) => v && qs.append(k, v))
    api(`/findings?${qs.toString()}`).then(setRows).catch((e) => setError(e.message))
  }, [filters])

  const counts = useMemo(() => {
    const out = {}
    rows.forEach((r) => { out[r.severity] = (out[r.severity] || 0) + 1 })
    return out
  }, [rows])

  async function setStatus(status) {
    if (!selected) return
    setBusy(true)
    try {
      const updated = await api(`/findings/${selected.id}`, { method: 'PATCH', body: { status } })
      setSelected(updated)
      setFilters({ ...filters })
    } catch (e) {
      setError(e.message)
    } finally {
      setBusy(false)
    }
  }

  return (
    <div>
      <header className="page-head">
        <div>
          <h1>Findings</h1>
          <p className="muted">{rows.length} findings match the filters. {meta.product_name} rescans and closes out anything that no longer exists.</p>
        </div>
      </header>
      {error ? <div className="error">{error}</div> : null}

      <div className="filterbar">
        <select value={filters.severity} onChange={(e) => setFilters({ ...filters, severity: e.target.value })}>
          <option value="">All severities</option>
          {SEVERITIES.map((s) => <option key={s} value={s}>{s}{counts[s] ? ` (${counts[s]})` : ''}</option>)}
        </select>
        <select value={filters.status} onChange={(e) => setFilters({ ...filters, status: e.target.value })}>
          <option value="">Any status</option>
          <option value="open">Open</option>
          <option value="resolved">Resolved</option>
          <option value="suppressed">Suppressed</option>
        </select>
        <select value={filters.account_id} onChange={(e) => setFilters({ ...filters, account_id: e.target.value })}>
          <option value="">All accounts</option>
          {accounts.map((a) => <option key={a.id} value={a.id}>{a.name}{a.is_demo ? ' (sample)' : ''}</option>)}
        </select>
        <select value={filters.check_id} onChange={(e) => setFilters({ ...filters, check_id: e.target.value })}>
          <option value="">All checks</option>
          {checks.map((c) => <option key={c.id} value={c.id}>{c.name}</option>)}
        </select>
        <input placeholder="Search resource or title" value={filters.q} onChange={(e) => setFilters({ ...filters, q: e.target.value })} />
      </div>

      <div className="panel table-panel">
        <table className="table">
          <thead>
            <tr><th>Severity</th><th>Finding</th><th>Resource</th><th>Service</th><th>Region</th><th>Status</th><th>Last seen</th></tr>
          </thead>
          <tbody>
            {rows.map((f) => (
              <tr key={f.id} onClick={() => setSelected(f)} className="clickable">
                <td><SeverityBadge value={f.severity} /></td>
                <td>{f.title}</td>
                <td className="mono small">{f.resource_id.replace(/^arn:aws:[^:]*:[^:]*:[^:]*:/, '')}</td>
                <td>{f.service}</td>
                <td className="small nowrap">{f.region || 'global'}</td>
                <td><StatusPill value={f.status} /></td>
                <td className="small muted">{when(f.last_seen)}</td>
              </tr>
            ))}
            {rows.length === 0 && <tr><td colSpan="7" className="muted">No findings match these filters.</td></tr>}
          </tbody>
        </table>
      </div>

      {selected && (
        <div className="drawer-backdrop" onClick={() => setSelected(null)}>
          <aside className="drawer" onClick={(e) => e.stopPropagation()}>
            <div className="drawer-head">
              <SeverityBadge value={selected.severity} />
              <button className="ghost small" onClick={() => setSelected(null)}>Close</button>
            </div>
            <h2>{selected.title}</h2>
            <div className="kv"><span>Check</span><div>{selected.check_name}</div></div>
            <div className="kv"><span>Resource</span><div className="mono small">{selected.resource_id}</div></div>
            <div className="kv"><span>Region</span><div>{selected.region || 'global'}</div></div>
            <div className="kv"><span>Status</span><div><StatusPill value={selected.status} /> {selected.is_demo ? <span className="tag">sample data</span> : null}</div></div>
            <div className="kv"><span>First seen</span><div>{when(selected.first_seen)}</div></div>
            <h3>What is wrong</h3>
            <p>{selected.description}</p>
            <h3>How to fix it</h3>
            <p className="fix">{selected.remediation}</p>
            <h3>Evidence from the API response</h3>
            <pre className="evidence">{JSON.stringify(selected.evidence, null, 2)}</pre>
            {can('findings:write') ? (
              <div className="drawer-actions">
                <button className="primary" disabled={busy} onClick={() => setStatus('resolved')}>Mark resolved</button>
                <button className="ghost" disabled={busy} onClick={() => setStatus('suppressed')}>Suppress</button>
                <button className="ghost" disabled={busy} onClick={() => setStatus('open')}>Reopen</button>
              </div>
            ) : (
              <p className="muted small">Your role can read findings but not change their status.</p>
            )}
          </aside>
        </div>
      )}
    </div>
  )
}
