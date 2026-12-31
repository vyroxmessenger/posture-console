import { useEffect, useState } from 'react'
import { api } from '../api'
import { useAuth } from '../auth'

export default function Users() {
  const { user, can } = useAuth()
  const [rows, setRows] = useState([])
  const [form, setForm] = useState({ email: '', name: '', password: '', role: 'viewer' })
  const [error, setError] = useState('')
  const [message, setMessage] = useState('')

  function load() {
    api('/users').then(setRows).catch((e) => setError(e.message))
  }
  useEffect(load, [])

  async function create(e) {
    e.preventDefault()
    setError('')
    setMessage('')
    try {
      await api('/users', { method: 'POST', body: form })
      setMessage(`${form.email} created with the ${form.role} role.`)
      setForm({ email: '', name: '', password: '', role: 'viewer' })
      load()
    } catch (e) {
      setError(e.message)
    }
  }

  async function patch(id, body) {
    setError('')
    try {
      await api(`/users/${id}`, { method: 'PATCH', body })
      load()
    } catch (e) {
      setError(e.message)
    }
  }

  return (
    <div>
      <header className="page-head">
        <div>
          <h1>Users and roles</h1>
          <p className="muted">Admins manage everything, analysts scan and triage, viewers only read. The API enforces the same rules the interface shows.</p>
        </div>
      </header>
      {error ? <div className="error">{error}</div> : null}
      {message ? <div className="notice">{message}</div> : null}
      <div className="panel table-panel">
        <table className="table">
          <thead><tr><th>Email</th><th>Name</th><th>Role</th><th>Status</th><th /></tr></thead>
          <tbody>
            {rows.map((u) => (
              <tr key={u.id}>
                <td>{u.email}{u.id === user.id ? ' (you)' : ''}</td>
                <td className="small">{u.name}</td>
                <td>
                  {can('users:write') ? (
                    <select value={u.role} onChange={(e) => patch(u.id, { role: e.target.value })}>
                      <option value="admin">admin</option>
                      <option value="analyst">analyst</option>
                      <option value="viewer">viewer</option>
                    </select>
                  ) : u.role}
                </td>
                <td className="small">{u.is_active ? 'active' : 'disabled'}</td>
                <td>
                  {can('users:write') && u.id !== user.id ? (
                    <button className="ghost small" onClick={() => patch(u.id, { is_active: !u.is_active })}>
                      {u.is_active ? 'Disable' : 'Enable'}
                    </button>
                  ) : null}
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>

      {can('users:write') && (
        <form className="panel connect-form" onSubmit={create}>
          <div className="panel-head"><h2>Add a user</h2></div>
          <div className="form-grid">
            <label>Email<input value={form.email} onChange={(e) => setForm({ ...form, email: e.target.value })} required /></label>
            <label>Name<input value={form.name} onChange={(e) => setForm({ ...form, name: e.target.value })} /></label>
            <label>Temporary password<input type="password" value={form.password} onChange={(e) => setForm({ ...form, password: e.target.value })} minLength={8} required /></label>
            <label>Role
              <select value={form.role} onChange={(e) => setForm({ ...form, role: e.target.value })}>
                <option value="admin">admin</option>
                <option value="analyst">analyst</option>
                <option value="viewer">viewer</option>
              </select>
            </label>
          </div>
          <button className="primary">Create user</button>
        </form>
      )}
    </div>
  )
}
