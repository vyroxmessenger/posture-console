import { createContext, useContext, useEffect, useState } from 'react'
import { api, getToken, setToken } from './api'

const AuthContext = createContext(null)

export function AuthProvider({ children }) {
  const [user, setUser] = useState(null)
  const [meta, setMeta] = useState({ product_name: 'Security console', tagline: '', version: '' })
  const [loading, setLoading] = useState(true)

  useEffect(() => {
    api('/meta').then(setMeta).catch(() => {})
    if (!getToken()) {
      setLoading(false)
      return
    }
    api('/auth/me')
      .then(setUser)
      .catch(() => setToken(''))
      .finally(() => setLoading(false))
  }, [])

  async function login(email, password) {
    const data = await api('/auth/login', { method: 'POST', body: { email, password } })
    setToken(data.token)
    setUser(data.user)
    return data.user
  }

  async function demoLogin() {
    const data = await api('/auth/demo-login', { method: 'POST' })
    setToken(data.token)
    setUser(data.user)
    return data.user
  }

  function logout() {
    setToken('')
    setUser(null)
    location.href = '/login'
  }

  const can = (perm) => {
    if (!user) return false
    if (user.role === 'admin') return true
    if (user.role === 'analyst')
      return ['findings:read', 'findings:write', 'scans:run', 'accounts:manage', 'alerts:manage', 'reports:generate', 'audit:read'].includes(perm)
    return perm === 'findings:read'
  }

  return (
    <AuthContext.Provider value={{ user, meta, loading, login, demoLogin, logout, can }}>
      {children}
    </AuthContext.Provider>
  )
}

export const useAuth = () => useContext(AuthContext)
