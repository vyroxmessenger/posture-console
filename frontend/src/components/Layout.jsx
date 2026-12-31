import { NavLink } from 'react-router-dom'
import { useAuth } from '../auth'

const NAV = [
  { to: '/', label: 'Dashboard', end: true },
  { to: '/findings', label: 'Findings' },
  { to: '/accounts', label: 'Cloud accounts' },
  { to: '/alerts', label: 'Alerts' },
  { to: '/reports', label: 'Posture reports' },
  { to: '/audit', label: 'Audit log', perm: 'audit:read' },
  { to: '/users', label: 'Users and roles', perm: 'users:read' },
]

export default function Layout({ children }) {
  const { user, meta, logout, can } = useAuth()
  return (
    <div className="shell">
      <aside className="sidebar">
        <div className="brand">
          <div className="brand-mark">&#128737;</div>
          <div>
            <div className="brand-name">{meta.product_name}</div>
            <div className="brand-tag">{meta.tagline}</div>
          </div>
        </div>
        <nav>
          {NAV.filter((n) => !n.perm || can(n.perm)).map((n) => (
            <NavLink key={n.to} to={n.to} end={n.end} className={({ isActive }) => (isActive ? 'nav-item active' : 'nav-item')}>
              {n.label}
            </NavLink>
          ))}
        </nav>
        <div className="sidebar-foot">
          <div className="user-block">
            <div className="user-name">{user.name || user.email}</div>
            <div className="user-role">{user.role}</div>
          </div>
          <button className="ghost small" onClick={logout}>Sign out</button>
        </div>
      </aside>
      <main className="main">{children}</main>
    </div>
  )
}
