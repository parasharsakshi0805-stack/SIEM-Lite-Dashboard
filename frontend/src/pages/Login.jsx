import React, { useState } from 'react';
import { useNavigate } from 'react-router-dom';
import api from '../api';
import { Shield, User, KeyRound, Radio, ArrowRight } from 'lucide-react';
import './Login.css';

const Login = ({ onLogin }) => {
  const [username, setUsername] = useState('admin');
  const [password, setPassword] = useState('admin1234');
  const [error, setError] = useState(null);
  const [submitting, setSubmitting] = useState(false);
  const navigate = useNavigate();

  const handleSubmit = async (e) => {
    e.preventDefault();
    setError(null);
    setSubmitting(true);

    const body = new URLSearchParams();
    body.append('username', username);
    body.append('password', password);

    try {
      await api.post('/auth/login', body, {
        headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
      });
      onLogin();
      navigate('/');
    } catch (err) {
      if (err.response && err.response.status === 401) {
        setError('Authentication rejected: Invalid username or password.');
      } else if (err.response && err.response.status === 429) {
        setError('Rate limit triggered: Too many attempts. Wait 60s.');
      } else {
        setError('Gateway connection failed: Is backend service running on port 8000?');
      }
    } finally {
      setSubmitting(false);
    }
  };

  const handleQuickFill = () => {
    setUsername('admin');
    setPassword('admin1234');
  };

  return (
    <div className="login-container">
      <div className="login-card">
        <div className="login-header">
          <div className="shield-icon-container">
            <Shield className="shield-icon" size={36} />
            <div className="login-radar-sweep"></div>
          </div>
          
          <h2 className="auth-title">SIEM-LITE // SOC ACCESS</h2>
          <div className="status-badge">
            <Radio size={12} className="status-dot-pulse" />
            <span>SECURE GATEWAY ENCRYPTION</span>
          </div>
        </div>

        {error && (
          <div className="login-error" role="alert">
            {error}
          </div>
        )}
        
        <form className="login-form" onSubmit={handleSubmit}>
          <div className="form-group">
            <label htmlFor="username">Analyst Handle / Identity</label>
            <div className="input-wrapper">
              <User size={16} className="input-icon" />
              <input 
                type="text" 
                id="username" 
                placeholder="admin" 
                value={username}
                onChange={(e) => setUsername(e.target.value)}
                required 
                autoComplete="off"
                spellCheck="false"
              />
            </div>
          </div>
          
          <div className="form-group">
            <label htmlFor="password">Security Clearance Token</label>
            <div className="input-wrapper">
              <KeyRound size={16} className="input-icon" />
              <input 
                type="password" 
                id="password" 
                placeholder="••••••••" 
                value={password}
                onChange={(e) => setPassword(e.target.value)}
                required 
              />
            </div>
          </div>

          <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center' }}>
            <button 
              type="button" 
              className="quick-fill-btn" 
              onClick={handleQuickFill}
              title="Click to populate demo administrator credentials"
            >
              Demo Credentials (admin / admin1234)
            </button>
          </div>
          
          <button type="submit" className="login-button" disabled={submitting}>
            <span>{submitting ? 'Authenticating with SOC Gateway...' : 'Initialize Console Session'}</span>
            <ArrowRight size={16} />
          </button>
        </form>
      </div>
    </div>
  );
};

export default Login;
