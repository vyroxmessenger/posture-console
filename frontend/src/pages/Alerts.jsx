import { useEffect, useState } from 'react'
import { api } from '../api'
import { SeverityBadge, when } from '../components/ui'
import { useAuth } from '../auth'

export default function Alerts() {
  const { can } = useAuth()
  const [rows, setRows] = useState([])
  const [filter, setFilter] = useState('')
  const [error, setError] = useState('')

  function load() {
    const qs = filter ? `?status=${filter}` : ''
    api(`/alerts${qs}`).then(setRows).catch((e) => setError(e.message))
  }
  useEffect(load, [filter])

  async function ack(id) {
    try {
      await api(`/alerts/${id}/ack`, { method: 'POST' })
      load()
    } catch (e) {
      setError(e.message)
    }
  }

  return (
    <div>
      <header className="page-head">
        <div>
          <h1>Security alerts</h1>
          <p className="muted">A new critical or high finding raises an alert the moment a scan finds it.</p>
        </div>
        <select value={filter} onChange={(e) => setFilter(e.target.value)}>
          <option value="">All alerts</option>
          <option value="open">Open</option>
          <option value="acknowledged">Acknowledged</option>
        </select>
      </header>
      {error ? <div className="error">{error}</div> : null}
      <div className="panel table-panel">
        <table className="table">
          <thead><tr><th>Severity</th><th>Alert</th><th>Detail</th><th>Raised</th><th>Status</th><th /></tr></thead>
          <tbody>
            {rows.map((a) => (
              <tr key={a.id}>
                <td><SeverityBadge value={a.severity} /></td>
                <td>{a.title}</td>
                <td className="mono small">{a.detail}</td>
                <td className="small muted">{when(a.created_at)}</td>
                <td className="small">{a.status}{a.acknowledged_by ? ` · ${a.acknowledged_by}` : ''}</td>
                <td>
                  {a.status === 'open' && can('alerts:manage') ? (
                    <button className="ghost small" onClick={() => ack(a.id)}>Acknowledge</button>
                  ) : null}
                </td>
              </tr>
            ))}
            {rows.length === 0 && <tr><td colSpan="6" className="muted">No alerts.</td></tr>}
          </tbody>
        </table>
      </div>
    </div>
  )
}
