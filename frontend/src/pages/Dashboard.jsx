import { useEffect, useState } from 'react'
import { Link } from 'react-router-dom'
import { api } from '../api'
import { Bars, ScoreRing, SeverityBadge, Sparkline, StatCard, StatusPill, when } from '../components/ui'
import { useAuth } from '../auth'

const SEV_COLOR = { critical: 'var(--crit)', high: 'var(--high)', medium: 'var(--med)', low: 'var(--low)' }

export default function Dashboard() {
  const { can } = useAuth()
  const [data, setData] = useState(null)
  const [error, setError] = useState('')
  const [scanning, setScanning] = useState(false)

  function load() {
    api('/dashboard').then(setData).catch((e) => setError(e.message))
  }
  useEffect(load, [])

  async function rescan() {
    if (!data?.accounts?.length) return
    setScanning(true)
    setError('')
    try {
      for (const acc of data.accounts) {
        await api(`/accounts/${acc.id}/scan`, { method: 'POST' })
      }
      load()
    } catch (e) {
      setError(e.message)
    } finally {
      setScanning(false)
    }
  }

  if (error && !data) return <div className="error">{error}</div>
  if (!data) return <div className="loading">Loading posture...</div>

  const checksFailing = data.by_check.map((c) => ({ ...c, label: c.name }))
  const demoAccount = data.accounts.find((a) => a.is_demo)

  return (
    <div>
      <header className="page-head">
        <div>
          <h1>Security posture</h1>
          <p className="muted">
            {data.last_scan ? `Last scan ${when(data.last_scan.finished_at)} · ${data.last_scan.resources_scanned} resources · ${data.last_scan.checks.length} checks` : 'No scan has run yet'}
          </p>
        </div>
        <div className="head-actions">
          {can('scans:run') && data.accounts.length > 0 && (
            <button className="primary" onClick={rescan} disabled={scanning}>
              {scanning ? 'Scanning...' : 'Run scan'}
            </button>
          )}
        </div>
      </header>

      {demoAccount && (
        <div className="sample-banner">
          <strong>Sample data.</strong> The account "{demoAccount.name}" is a demo workspace seeded with example findings. Nothing here comes from a real AWS account.{' '}
          {can('accounts:manage') && <Link to="/accounts">Connect a read-only AWS key to scan your own account</Link>}
        </div>
      )}
      {error ? <div className="error">{error}</div> : null}

      <section className="grid-2">
        <div className="panel score-panel">
          <ScoreRing score={data.score} />
          <div className="score-meta">
            <div className="score-title">{data.score >= 80 ? 'Good posture' : data.score >= 55 ? 'Needs work' : 'At risk'}</div>
            <p className="muted small">
              Share of checks passing on the latest scan of each connected account.
            </p>
            <div className="score-foot">
              <span>{data.open_total} open</span>
              <span>{data.resolved_total} resolved</span>
              <span>{data.suppressed_total} suppressed</span>
            </div>
          </div>
        </div>
        <div className="panel">
          <div className="panel-head">
            <h2>Open findings by severity</h2>
          </div>
          <div className="sev-cards">
            {Object.entries(data.counts).map(([sev, count]) => (
              <StatCard key={sev} label={sev} value={count} tone={sev} />
            ))}
          </div>
        </div>
      </section>

      <section className="grid-2">
        <div className="panel">
          <div className="panel-head">
            <h2>Failing checks</h2>
            <Link className="link small" to="/findings">All findings</Link>
          </div>
          <Bars items={checksFailing} />
        </div>
        <div className="panel">
          <div className="panel-head">
            <h2>Scan history</h2>
          </div>
          <Sparkline points={data.score_history} width={420} height={70} />
          <div className="muted small" style={{ marginTop: 8 }}>
            {data.score_history.length} completed scan{data.score_history.length === 1 ? '' : 's'} on record.
          </div>
        </div>
      </section>

      <section className="grid-2">
        <div className="panel">
          <div className="panel-head">
            <h2>Priority findings</h2>
            <Link className="link small" to="/findings">Open list</Link>
          </div>
          <table className="table compact">
            <thead>
              <tr><th>Severity</th><th>Finding</th><th>Resource</th></tr>
            </thead>
            <tbody>
              {data.recent_findings.map((f) => (
                <tr key={f.id}>
                  <td><SeverityBadge value={f.severity} /></td>
                  <td>{f.title}</td>
                  <td className="mono small">{f.resource_id.replace(/^arn:aws:[^:]*:[^:]*:[^:]*:/, '')}</td>
                </tr>
              ))}
              {data.recent_findings.length === 0 && <tr><td colSpan="3" className="muted">No open findings.</td></tr>}
            </tbody>
          </table>
        </div>
        <div className="panel">
          <div className="panel-head">
            <h2>Security alerts</h2>
            <Link className="link small" to="/alerts">Alert centre</Link>
          </div>
          <ul className="feed">
            {data.alerts.map((a) => (
              <li key={a.id}>
                <SeverityBadge value={a.severity} />
                <div>
                  <div className="feed-title">{a.title}</div>
                  <div className="muted small">{when(a.created_at)} · {a.status}</div>
                </div>
              </li>
            ))}
            {data.alerts.length === 0 && <li className="muted small">No alerts raised yet. New critical and high findings raise an alert.</li>}
          </ul>
        </div>
      </section>
    </div>
  )
}
