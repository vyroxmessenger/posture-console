import { useEffect, useState } from 'react'
import { api } from '../api'
import { when } from '../components/ui'

export default function Audit() {
  const [rows, setRows] = useState([])
  const [q, setQ] = useState('')
  const [error, setError] = useState('')

  useEffect(() => {
    const qs = q ? `?action=${encodeURIComponent(q)}` : ''
    api(`/audit${qs}`).then(setRows).catch((e) => setError(e.message))
  }, [q])

  return (
    <div>
      <header className="page-head">
        <div>
          <h1>Audit log</h1>
          <p className="muted">Every sign-in, scan, credential change, status change and report is recorded with the actor and IP.</p>
        </div>
        <input placeholder="Filter by action" value={q} onChange={(e) => setQ(e.target.value)} />
      </header>
      {error ? <div className="error">{error}</div> : null}
      <div className="panel table-panel">
        <table className="table">
          <thead><tr><th>When</th><th>Actor</th><th>Role</th><th>Action</th><th>Target</th><th>Detail</th><th>IP</th></tr></thead>
          <tbody>
            {rows.map((r) => (
              <tr key={r.id}>
                <td className="small muted">{when(r.ts)}</td>
                <td className="small">{r.actor}</td>
                <td className="small">{r.actor_role || '--'}</td>
                <td className="mono small">{r.action}</td>
                <td className="small">{r.target}</td>
                <td className="small muted">{r.detail}</td>
                <td className="mono small muted">{r.ip || '--'}</td>
              </tr>
            ))}
            {rows.length === 0 && <tr><td colSpan="7" className="muted">No audit entries.</td></tr>}
          </tbody>
        </table>
      </div>
    </div>
  )
}
