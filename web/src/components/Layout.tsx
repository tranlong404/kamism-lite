import { useState } from 'react';
import { NavLink, Outlet, useNavigate } from 'react-router-dom';
import {
  Activity,
  AppWindow,
  BookOpen,
  KeyRound,
  LayoutDashboard,
  LogOut,
  Moon,
  Package,
  ScrollText,
  Settings,
  ShieldBan,
  Sun,
} from 'lucide-react';
import { applyTheme, clearToken, getTheme } from '../lib/api';

const navItems = [
  { to: '/', label: 'Dashboard', icon: LayoutDashboard },
  { to: '/apps', label: 'Apps', icon: AppWindow },
  { to: '/payloads', label: 'Payloads', icon: Package },
  { to: '/cards', label: 'License Keys', icon: KeyRound },
  { to: '/activations', label: 'Devices', icon: Activity },
  { to: '/blacklist', label: 'Blacklist', icon: ShieldBan },
  { to: '/logs', label: 'Audit Logs', icon: ScrollText },
  { to: '/docs', label: 'API Snippets', icon: BookOpen },
  { to: '/settings', label: 'Settings', icon: Settings },
];

export default function Layout() {
  const navigate = useNavigate();
  const [theme, setTheme] = useState<'dark' | 'light'>(getTheme());

  const toggleTheme = () => {
    const next = theme === 'dark' ? 'light' : 'dark';
    applyTheme(next);
    setTheme(next);
  };

  const logout = () => {
    clearToken();
    navigate('/login');
  };

  return (
    <div className="app-shell">
      <aside className="sidebar">
        <div className="brand">
          <KeyRound size={20} color="#3b82f6" />
          <span>KamiSM</span>
          <span className="brand-badge">LITE</span>
        </div>

        <nav className="nav-list">
          {navItems.map(({ to, label, icon: Icon }) => (
            <NavLink
              key={to}
              to={to}
              end={to === '/'}
              className={({ isActive }) => `nav-item${isActive ? ' active' : ''}`}
            >
              <Icon size={16} />
              <span>{label}</span>
            </NavLink>
          ))}
        </nav>

        <div className="sidebar-footer">
          <button type="button" className="btn btn-sm" onClick={toggleTheme}>
            {theme === 'dark' ? <Sun size={14} /> : <Moon size={14} />}
            <span>{theme === 'dark' ? 'Light Theme' : 'Dark Theme'}</span>
          </button>
          <button type="button" className="btn btn-sm btn-danger" onClick={logout}>
            <LogOut size={14} />
            <span>Sign Out</span>
          </button>
        </div>
      </aside>

      <main className="main">
        <Outlet />
      </main>
    </div>
  );
}
