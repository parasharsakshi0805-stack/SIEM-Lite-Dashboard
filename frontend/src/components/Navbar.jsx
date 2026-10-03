import { Link, useLocation, useNavigate } from 'react-router-dom';

export default function Navbar({ onLogout, openIncidents = 0 }) {
  const location = useLocation();
  const navigate = useNavigate();

  const isActive = (path) => {
    if (path === '/') return location.pathname === '/' ? 'active' : '';
    return location.pathname.startsWith(path) ? 'active' : '';
  };

  const handleLogout = () => {
    onLogout();
    navigate('/login');
  };

  return (
    <nav className="navbar">
      <div className="navbar-brand">
        <div className="logo-dot"></div>
        <span className="logo-text">SIEM-lite</span>
      </div>
      <div className="navbar-links">
        <Link to="/" className={`nav-link ${isActive('/')}`}>Overview</Link>
        <Link to="/incidents" className={`nav-link ${isActive('/incidents')}`}>
          Incidents
          {openIncidents > 0 && <span className="nav-count">{openIncidents}</span>}
        </Link>
        <Link to="/anomalies" className={`nav-link ${isActive('/anomalies')}`}>Alerts</Link>
        <Link to="/logs" className={`nav-link ${isActive('/logs')}`}>System Logs</Link>
        <button type="button" className="nav-link nav-logout" onClick={handleLogout}>
          Logout
        </button>
      </div>
    </nav>
  );
}
