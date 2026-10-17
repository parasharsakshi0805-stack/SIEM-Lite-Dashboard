import { useCallback, useEffect, useState } from 'react';
import { BrowserRouter as Router, Routes, Route, Navigate } from 'react-router-dom';
import api from './api';
import Navbar from './components/Navbar';
import ThreatTicker from './components/ThreatTicker';
import Overview from './pages/Overview';
import Anomalies from './pages/Anomalies';
import Incidents from './pages/Incidents';
import IncidentDetail from './pages/IncidentDetail';
import Logs from './pages/Logs';
import Login from './pages/Login';
import { AlertTriangle, Activity } from 'lucide-react';
import './App.css';

const POLL_SECONDS = 10;

function App() {
  const [stats, setStats] = useState(null);
  const [theme, setTheme] = useState(localStorage.getItem('theme') || 'dark');
  const [anomalies, setAnomalies] = useState([]);
  const [incidents, setIncidents] = useState([]);
  const [timeline, setTimeline] = useState([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState(null);
  const [isAuthenticated, setIsAuthenticated] = useState(false);
  const [checkingAuth, setCheckingAuth] = useState(true);
  const [refreshing, setRefreshing] = useState(false);
  const [countdown, setCountdown] = useState(POLL_SECONDS);

  useEffect(() => {
    api.get('/auth/me')
      .then(() => setIsAuthenticated(true))
      .catch(() => setIsAuthenticated(false))
      .finally(() => setCheckingAuth(false));
  }, []);

  const handleLogout = () => {
    api.post('/auth/logout').finally(() => setIsAuthenticated(false));
  };

  useEffect(() => {
    document.documentElement.setAttribute('data-theme', theme);
    localStorage.setItem('theme', theme);
  }, [theme]);

  const toggleTheme = () => {
    setTheme(prev => prev === 'dark' ? 'light' : 'dark');
  };

  // Reload everything. Pages call it after an action (Acknowledge, Resolve...)
  const loadData = useCallback(() => {
    setRefreshing(true);
    return Promise.all([
      api.get('/logs/stats'),
      api.get('/anomalies?limit=500'),
      api.get('/logs/stats/timeline'),
      api.get('/incidents?limit=200'),
    ])
      .then(([statsRes, anomaliesRes, timelineRes, incidentsRes]) => {
        setStats(statsRes.data);
        setAnomalies(anomaliesRes.data || []);
        setTimeline(timelineRes.data || []);
        setIncidents(incidentsRes.data || []);
        setError(null);
      })
      .catch((err) => {
        setError('Failed to fetch telemetry data. Ensure backend service is active on port 8000.');
        console.error(err);
      })
      .finally(() => {
        setRefreshing(false);
        setCountdown(POLL_SECONDS);
      });
  }, []);

  // Polling & countdown ticker
  useEffect(() => {
    if (!isAuthenticated) {
      setLoading(false);
      return undefined;
    }
    setLoading(true);
    loadData().finally(() => setLoading(false));

    const countdownTimer = setInterval(() => {
      setCountdown((prev) => {
        if (prev <= 1) {
          loadData();
          return POLL_SECONDS;
        }
        return prev - 1;
      });
    }, 1000);

    return () => clearInterval(countdownTimer);
  }, [isAuthenticated, loadData]);

  if (checkingAuth || (loading && !stats && isAuthenticated)) {
    return (
      <div className="loading-container">
        <div className="soc-loader">
          <div className="radar-spinner"></div>
          <Activity size={32} className="loader-center-icon" />
        </div>
        <p className="loading-text">INITIALIZING SEC_OPS DASHBOARD...</p>
        <span className="loading-sub">Connecting to local telemetry ingestion pipelines</span>
      </div>
    );
  }

  const guard = (element) => (isAuthenticated ? element : <Navigate to="/login" />);

  return (
    <Router>
      <div className="dashboard-container">
        {isAuthenticated && (
          <>
            <Navbar 
              onLogout={handleLogout} 
              openIncidents={stats?.summary?.open_incidents ?? 0} 
              criticalCount={stats?.summary?.critical_count ?? 0}
              theme={theme} 
              toggleTheme={toggleTheme}
              onRefresh={loadData}
              refreshing={refreshing}
              countdown={countdown}
            />
            <ThreatTicker anomalies={anomalies} incidents={incidents} />
          </>
        )}

        {error && isAuthenticated && (
          <div className="error-banner">
            <AlertTriangle size={20} className="error-icon" />
            <div className="error-content">
              <strong>TELEMETRY SYNC WARNING:</strong> {error}
            </div>
            <button type="button" className="btn-error-retry" onClick={loadData}>Retry</button>
          </div>
        )}

        <div className={isAuthenticated ? 'page-wrapper' : ''}>
          <Routes>
            <Route
              path="/login"
              element={isAuthenticated ? <Navigate to="/" /> : <Login onLogin={() => setIsAuthenticated(true)} />}
            />
            <Route path="/" element={guard(<Overview stats={stats} timeline={timeline} anomalies={anomalies} incidents={incidents} onRefresh={loadData} />)} />
            <Route path="/incidents" element={guard(<Incidents incidents={incidents} onChange={loadData} />)} />
            <Route path="/incidents/:id" element={guard(<IncidentDetail onChange={loadData} />)} />
            <Route path="/anomalies" element={guard(<Anomalies anomalies={anomalies} onChange={loadData} />)} />
            <Route path="/logs" element={guard(<Logs />)} />
          </Routes>
        </div>
      </div>
    </Router>
  );
}

export default App;
