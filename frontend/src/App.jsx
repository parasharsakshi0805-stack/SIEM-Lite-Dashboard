import { useCallback, useEffect, useState } from 'react';
import { BrowserRouter as Router, Routes, Route, Navigate } from 'react-router-dom';
import api from './api';
import Navbar from './components/Navbar';
import Overview from './pages/Overview';
import Anomalies from './pages/Anomalies';
import Incidents from './pages/Incidents';
import IncidentDetail from './pages/IncidentDetail';
import Logs from './pages/Logs';
import Login from './pages/Login';
import './App.css';

const POLL_MS = 10000; // refresh the dashboard data every 10 seconds

function App() {
  const [stats, setStats] = useState(null);
  const [anomalies, setAnomalies] = useState([]);
  const [incidents, setIncidents] = useState([]);
  const [timeline, setTimeline] = useState([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState(null);
  const [isAuthenticated, setIsAuthenticated] = useState(false);
  const [checkingAuth, setCheckingAuth] = useState(true);

  useEffect(() => {
    api.get('/auth/me')
      .then(() => setIsAuthenticated(true))
      .catch(() => setIsAuthenticated(false))
      .finally(() => setCheckingAuth(false));
  }, []);

  const handleLogout = () => {
    api.post('/auth/logout').finally(() => setIsAuthenticated(false));
  };

  // One function that (re)loads everything. Pages call it after an action
  // (Acknowledge, Resolve...) so the numbers update straight away.
  const loadData = useCallback(() => {
    return Promise.all([
      api.get('/logs/stats'),
      api.get('/anomalies?limit=500'),
      api.get('/logs/stats/timeline'),
      api.get('/incidents?limit=200'),
    ])
      .then(([statsRes, anomaliesRes, timelineRes, incidentsRes]) => {
        setStats(statsRes.data);
        setAnomalies(anomaliesRes.data);
        setTimeline(timelineRes.data);
        setIncidents(incidentsRes.data);
        setError(null);
      })
      .catch((err) => {
        setError('Failed to fetch dashboard data. Is the backend running?');
        console.error(err);
      });
  }, []);

  useEffect(() => {
    if (!isAuthenticated) {
      setLoading(false);
      return undefined;
    }
    setLoading(true);
    loadData().finally(() => setLoading(false));
    const timer = setInterval(loadData, POLL_MS);
    return () => clearInterval(timer);
  }, [isAuthenticated, loadData]);

  if (checkingAuth || (loading && !stats && isAuthenticated)) {
    return (
      <div className="loading-container">
        <div className="spinner"></div>
        <p>Initializing Security Dashboard...</p>
      </div>
    );
  }

  const guard = (element) => (isAuthenticated ? element : <Navigate to="/login" />);

  return (
    <Router>
      <div className="dashboard-container">
        {isAuthenticated && (
          <Navbar onLogout={handleLogout} openIncidents={stats?.summary?.open_incidents ?? 0} />
        )}

        {error && isAuthenticated && (
          <div className="error-banner">
            <svg width="24" height="24" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round">
              <circle cx="12" cy="12" r="10"></circle>
              <line x1="12" y1="8" x2="12" y2="12"></line>
              <line x1="12" y1="16" x2="12.01" y2="16"></line>
            </svg>
            {error}
          </div>
        )}

        <div className={isAuthenticated ? 'page-wrapper' : ''}>
          <Routes>
            <Route
              path="/login"
              element={isAuthenticated ? <Navigate to="/" /> : <Login onLogin={() => setIsAuthenticated(true)} />}
            />
            <Route path="/" element={guard(<Overview stats={stats} timeline={timeline} />)} />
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
