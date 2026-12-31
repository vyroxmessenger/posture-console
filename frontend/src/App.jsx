import { useEffect } from 'react'
import { Navigate, Route, Routes } from 'react-router-dom'
import { useAuth } from './auth'
import Layout from './components/Layout'
import Login from './pages/Login'
import Dashboard from './pages/Dashboard'
import Findings from './pages/Findings'
import Accounts from './pages/Accounts'
import Alerts from './pages/Alerts'
import Reports from './pages/Reports'
import Audit from './pages/Audit'
import Users from './pages/Users'

function Protected({ children }) {
  const { user, loading } = useAuth()
  if (loading) return <div className="loading">Loading console...</div>
  if (!user) return <Navigate to="/login" replace />
  return <Layout>{children}</Layout>
}

export default function App() {
  const { user, loading, meta } = useAuth()
  useEffect(() => {
    if (meta?.product_name) document.title = `${meta.product_name} - ${meta.tagline || 'security console'}`
  }, [meta])
  if (loading) return <div className="loading">Loading console...</div>
  return (
    <Routes>
      <Route path="/login" element={user ? <Navigate to="/" replace /> : <Login />} />
      <Route path="/" element={<Protected><Dashboard /></Protected>} />
      <Route path="/findings" element={<Protected><Findings /></Protected>} />
      <Route path="/accounts" element={<Protected><Accounts /></Protected>} />
      <Route path="/alerts" element={<Protected><Alerts /></Protected>} />
      <Route path="/reports" element={<Protected><Reports /></Protected>} />
      <Route path="/audit" element={<Protected><Audit /></Protected>} />
      <Route path="/users" element={<Protected><Users /></Protected>} />
      <Route path="*" element={<Navigate to="/" replace />} />
    </Routes>
  )
}
