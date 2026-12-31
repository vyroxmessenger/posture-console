import { useEffect, useState } from 'react'
import { api } from '../api'
import { when } from '../components/ui'
import { useAuth } from '../auth'

export default function Accounts() {
  const { can } = useAuth()
  const [accounts, setAccounts] = useState([])
  const [form, setForm] = useState({ name: '', access_key_id: '', secret_access_key: '', region: 'us-east-1', regions: 'us-east-1' })
  const [message, setMessage] = useState(null)
  const [error, setError] = useState('')
  const [busy, setBusy] = useState('')
  const [scans, setScans] = useState({})

  function load() {
    api('/accounts').then(setAccounts).catch((e) => setError(e.message))
    api('/scans?limit=10').then((rows) => {
      const byAccount = {}
      rows.forEach((r) => { if (!byAccount[r.account_id]) byAccount[r.account_id] = r })
      setScans(byAccount)
    }).catch(() => {})
  }
  useEffect(load, [])

  async function connect(e) {
    e.preventDefault()
    setBusy('connect')
    setError('')
    setMessage(null)
    try {
      const payload = {
        name: form.name,
        access_key_id: form.access_key_id,
        secret_access_key: form.secret_access_key,
        region: form.region,
        regions: form.regions.split(',').map((r) => r.trim()).filter(Boolean),
        verify: true,
      }
      const created = await api('/accounts', { method: 'POST', body: payload })
      setMessage(`Connected ${created.name} (account ${created.account_number}). Run a scan to see findings.`)
      setForm({ name: '', access_key_id: '', secret_access_key: '', region: 'us-east-1', regions: 'us-east-1' })
      load()
    } catch (e) {
      setError(e.message)
    } finally {
      setBusy('')
    }
  }

  async function scan(account) {
    setBusy(account.id)
    setError('')
    setMessage(null)
    try {
      const result = await api(`/accounts/${account.id}/scan`, { method: 'POST' })
      const notes = (result.notes || []).filter((n) => n.check !== 'all')
      setMessage(
        `Scan finished: ${result.findings_count} findings across ${result.resources_scanned} resources, score ${result.score}.` +
          (notes.length ? ` Checks that could not run: ${notes.map((n) => n.check).join(', ')}.` : '')
      )
      load()
    } catch (e) {
      setError(e.message)
    } finally {
      setBusy('')
    }
  }

  async function remove(account) {
    if (!confirm(`Disconnect ${account.name}? Its findings, alerts and reports are deleted.`)) return
    setBusy(account.id)
    try {
      await api(`/accounts/${account.id}`, { method: 'DELETE' })
      load()
    } catch (e) {
      setError(e.message)
    } finally {
      setBusy('')
    }
  }

  return (
    <div>
      <header className="page-head">
        <div>
          <h1>Cloud accounts</h1>
          <p className="muted">Each account is scanned with the read-only credential you store here. Secrets are encrypted before they touch the database.</p>
        </div>
      </header>
      {error ? <div className="error">{error}</div> : null}
      {message ? <div className="notice">{message}</div> : null}

      <div className="account-grid">
        {accounts.map((a) => (
          <div className={`panel account-card ${a.is_demo ? 'is-demo' : ''}`} key={a.id}>
            <div className="account-head">
              <div>
                <h2>{a.name}</h2>
                <div className="muted small">AWS {a.account_number || 'account number pending'} · {a.region}</div>
              </div>
              {a.is_demo ? <span className="tag warn">sample workspace</span> : <span className="tag ok">read-only</span>}
            </div>
            <div className="account-meta">
              <div><span className="muted small">Last scan</span><div>{a.last_scan_at ? when(a.last_scan_at) : 'never'}</div></div>
              <div><span className="muted small">Last score</span><div>{scans[a.id]?.score ?? '--'}</div></div>
              <div><span className="muted small">Findings</span><div>{scans[a.id]?.findings_count ?? '--'}</div></div>
            </div>
            {can('scans:run') && (
              <div className="account-actions">
                <button className="primary" disabled={busy === a.id} onClick={() => scan(a)}>
                  {busy === a.id ? 'Scanning...' : 'Run scan'}
                </button>
                {can('accounts:manage') && !a.is_demo && (
                  <button className="ghost" disabled={busy === a.id} onClick={() => remove(a)}>Disconnect</button>
                )}
              </div>
            )}
          </div>
        ))}
      </div>

      {can('accounts:manage') ? (
        <form className="panel connect-form" onSubmit={connect}>
          <div className="panel-head"><h2>Connect an AWS account</h2></div>
          <p className="muted small">
            Create an IAM user or role with the read-only permissions listed in the README (s3:Get*, ec2:Describe*, iam:Get/List*, cloudtrail:Describe*, cloudtrail:GetTrailStatus, guardduty:List/Get, rds:DescribeDBInstances, sts:GetCallerIdentity). Paste the key here; it is verified with a real sts:GetCallerIdentity call and encrypted before it is stored.
          </p>
          <div className="form-grid">
            <label>Display name<input value={form.name} onChange={(e) => setForm({ ...form, name: e.target.value })} placeholder="Production account" required /></label>
            <label>Access key ID<input value={form.access_key_id} onChange={(e) => setForm({ ...form, access_key_id: e.target.value })} placeholder="AKIA..." required /></label>
            <label>Secret access key<input type="password" value={form.secret_access_key} onChange={(e) => setForm({ ...form, secret_access_key: e.target.value })} placeholder="••••••••" required /></label>
            <label>Regions (comma separated)<input value={form.regions} onChange={(e) => setForm({ ...form, regions: e.target.value })} /></label>
          </div>
          <button className="primary" disabled={busy === 'connect'}>{busy === 'connect' ? 'Verifying with AWS...' : 'Verify and connect'}</button>
        </form>
      ) : (
        <div className="panel"><p className="muted">Your role can view accounts but not connect new ones.</p></div>
      )}
    </div>
  )
}
