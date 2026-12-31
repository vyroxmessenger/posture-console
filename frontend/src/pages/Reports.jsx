import { useEffect, useState } from 'react'
import { api, downloadReport } from '../api'
import { when } from '../components/ui'
import { useAuth } from '../auth'

export default function Reports() {
  const { can } = useAuth()
  const [accounts, setAccounts] = useState([])
  const [reports, setReports] = useState([])
  const [accountId, setAccountId] = useState('')
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState('')

  function load() {
    api('/accounts').then((rows) => {
      setAccounts(rows)
      if (!accountId && rows.length) setAccountId(rows[0].id)
    }).catch(() => {})
    api('/reports').then(setReports).catch((e) => setError(e.message))
  }
  useEffect(load, [])

  async function generate() {
    setBusy(true)
    setError('')
    try {
      await api('/reports', { method: 'POST', body: { account_id: accountId } })
      load()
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
          <h1>Posture reports</h1>
          <p className="muted">A report is built from a completed scan: score, check results, every open finding with its remediation.</p>
        </div>
        {can('reports:generate') && (
          <div className="head-actions">
            <select value={accountId} onChange={(e) => setAccountId(e.target.value)}>
              {accounts.map((a) => <option key={a.id} value={a.id}>{a.name}{a.is_demo ? ' (sample)' : ''}</option>)}
            </select>
            <button className="primary" onClick={generate} disabled={busy || !accountId}>
              {busy ? 'Generating...' : 'Generate report'}
            </button>
          </div>
        )}
      </header>
      {error ? <div className="error">{error}</div> : null}
      <div className="panel table-panel">
        <table className="table">
          <thead><tr><th>Report</th><th>Score</th><th>Open findings</th><th>Checks passed</th><th>Created</th><th /></tr></thead>
          <tbody>
            {reports.map((r) => (
              <tr key={r.id}>
                <td>{r.title} {r.is_demo ? <span className="tag">sample</span> : null}</td>
                <td>{r.score}</td>
                <td>{r.summary?.open_findings ?? '--'}</td>
                <td>{r.summary?.checks_passed ?? '--'}/{r.summary?.checks_passed + r.summary?.checks_failed || '--'}</td>
                <td className="small muted">{when(r.created_at)} · {r.created_by}</td>
                <td><button className="ghost small" onClick={() => downloadReport(r.id, `${r.title}.html`)}>Download</button></td>
              </tr>
            ))}
            {reports.length === 0 && <tr><td colSpan="6" className="muted">No reports yet. Generate one after a scan.</td></tr>}
          </tbody>
        </table>
      </div>
    </div>
  )
}
