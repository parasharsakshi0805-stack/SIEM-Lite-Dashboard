import React, { useState, useEffect } from 'react';
import { Link, useLocation, useNavigate } from 'react-router-dom';
import { 
  Shield, 
  LayoutDashboard, 
  AlertOctagon, 
  Bell, 
  Terminal, 
  RefreshCw, 
  Sun, 
  Moon, 
  LogOut, 
  Clock
} from 'lucide-react';
import { calculateThreatLevel } from './helpers';

export default function Navbar({ 
  onLogout, 
  openIncidents = 0, 
  criticalCount = 0,
  theme, 
  toggleTheme, 
  onRefresh, 
  refreshing = false,
  countdown = 10 
}) {
  const location = useLocation();
  const navigate = useNavigate();
  const [utcTime, setUtcTime] = useState('');

  useEffect(() => {
    const updateTime = () => {
      const now = new Date();
      setUtcTime(now.toUTCString().slice(17, 25) + ' UTC');
    };
    updateTime();
    const interval = setInterval(updateTime, 1000);
    return () => clearInterval(interval);
  }, []);

  const isActive = (path) => {
    if (path === '/') return location.pathname === '/' ? 'active' : '';
    return location.pathname.startsWith(path) ? 'active' : '';
  };

  const threat = calculateThreatLevel(criticalCount, openIncidents);

  const handleLogout = () => {
    onLogout();
    navigate('/login');
  };

  return (
    <nav className="navbar">
      <div className="navbar-left">
        <Link to="/" className="navbar-brand">
          <div className="brand-icon-wrapper">
            <Shield className="brand-shield" size={24} />
            <div className="brand-radar-sweep"></div>
            <div className="brand-dot"></div>
          </div>
          <div className="brand-text-block">
            <span className="logo-text">SIEM<span className="logo-highlight">-LITE</span></span>
            <span className="brand-tag">SOC COMMAND // v2.4</span>
          </div>
        </Link>

        {/* Dynamic Threat Posture Badge */}
        <div className="threat-posture-badge" style={{ borderColor: `${threat.color}66`, background: threat.bg }}>
          <div className="threat-pulse-indicator" style={{ backgroundColor: threat.color, boxShadow: `0 0 10px ${threat.color}` }}></div>
          <span className="threat-level-text" style={{ color: threat.color }}>{threat.level}</span>
        </div>
      </div>

      <div className="navbar-links">
        <Link to="/" className={`nav-link ${isActive('/')}`}>
          <LayoutDashboard size={16} />
          <span>Overview</span>
        </Link>
        <Link to="/incidents" className={`nav-link ${isActive('/incidents')}`}>
          <AlertOctagon size={16} />
          <span>Incidents</span>
          {openIncidents > 0 && (
            <span className="nav-count-badge pulse">{openIncidents}</span>
          )}
        </Link>
        <Link to="/anomalies" className={`nav-link ${isActive('/anomalies')}`}>
          <Bell size={16} />
          <span>Alerts</span>
        </Link>
        <Link to="/logs" className={`nav-link ${isActive('/logs')}`}>
          <Terminal size={16} />
          <span>System Logs</span>
        </Link>
      </div>

      <div className="navbar-right">
        {/* Real-time UTC SOC Clock */}
        <div className="soc-clock" title="Coordinated Universal Time (UTC)">
          <Clock size={13} className="clock-icon" />
          <span className="mono">{utcTime || '00:00:00 UTC'}</span>
        </div>

        {/* Dynamic Auto-refresh Trigger with countdown */}
        <button 
          type="button" 
          className={`refresh-btn ${refreshing ? 'spinning' : ''}`}
          onClick={onRefresh}
          title={`Syncing live telemetry every 10s. Click to refresh now.`}
        >
          <RefreshCw size={14} />
          <span className="refresh-countdown mono">{countdown}s</span>
        </button>

        {/* Theme Toggle */}
        <button 
          type="button" 
          className={`theme-toggle ${theme}`} 
          onClick={toggleTheme} 
          title="Toggle Cyber Theme"
          aria-label={`Switch to ${theme === 'dark' ? 'light' : 'dark'} mode`}
        >
          <div className="theme-toggle-track">
            <div className="theme-toggle-thumb">
              {theme === 'dark' ? <Moon size={13} className="theme-icon" /> : <Sun size={13} className="theme-icon" />}
            </div>
          </div>
        </button>

        {/* Logout */}
        <button 
          type="button" 
          className="nav-logout-btn" 
          onClick={handleLogout}
          title="Sign out of SOC Console"
        >
          <LogOut size={16} />
          <span>Exit</span>
        </button>
      </div>
    </nav>
  );
}
