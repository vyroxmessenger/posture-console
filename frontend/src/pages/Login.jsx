import { useState } from 'react'
import { useAuth } from '../auth'

export default function Login() {
  const { login, demoLogin, meta } = useAuth()
  const [email, setEmail] = useState('')
  const [password, setPassword] = useState('')
  const [error, setError] = useState('')
  const [busy, setBusy] = useState(false)

  async function submit(e) {
    e.preventDefault()
    setBusy(true)
    setError('')
    try {
      await login(email, password)
    } catch (err) {
      setError(err.message)
    } finally {
      setBusy(false)
    }
  }

  return (
    <div className="login-wrap">
      <form className="login-card" onSubmit={submit}>
        <div className="brand-mark big">&#128737;</div>
        <h1>{meta.product_name}</h1>
        <p className="muted">{meta.tagline}</p>
        <label>Email</label>
        <input value={email} onChange={(e) => setEmail(e.target.value)} placeholder="you@company.com" autoFocus />
        <label>Password</label>
        <input type="password" value={password} onChange={(e) => setPassword(e.target.value)} placeholder="••••••••" />
        {error ? <div className="error">{error}</div> : null}
        <button className="primary" disabled={busy}>{busy ? 'Signing in...' : 'Sign in'}</button>
        {meta.public_demo ? (
          <button type="button" className="ghost" disabled={busy} onClick={async () => { setBusy(true); try { await demoLogin() } catch (e) { setError(e.message) } finally { setBusy(false) } }}>
            Open the demo workspace
          </button>
        ) : null}
        <div className="muted small center">{meta.public_demo ? 'The demo workspace is read-only and shows sample findings only.' : 'Role-based access: admin, analyst and read-only viewer accounts are separate.'}</div>
      </form>
    </div>
  )
}
