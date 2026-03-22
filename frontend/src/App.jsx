import { useState } from 'react';
import { motion } from 'framer-motion';
import { Search, ShieldAlert, Activity } from 'lucide-react';

const formatCurrency = (val) => new Intl.NumberFormat('en-US', { style: 'currency', currency: 'USD', maximumFractionDigits: 0 }).format(val);

export default function App() {
  const [domain, setDomain] = useState('');
  const [loading, setLoading] = useState(false);
  const [data, setData] = useState(null);
  const [error, setError] = useState('');

  const handleScan = async (e) => {
    e.preventDefault();
    if (!domain.trim()) return;

    setLoading(true);
    setError('');
    setData(null);

    try {
      // Direct integration to the SentinelQuant Tier 2 Backend
      const resp = await fetch(`http://localhost:8001/analyze?domain=${encodeURIComponent(domain)}`);
      if (!resp.ok) throw new Error('API Error: Backend could not resolve target or scan effectively.');
      const result = await resp.json();
      setData(result);
    } catch (err) {
      setError(err.message);
    } finally {
      setLoading(false);
    }
  };

  return (
    <div className="container">
      <header className="header">
        <h1>SentinelQuant</h1>
        <p>Agentic OSINT & Cyber-Risk Engine</p>
      </header>

      <form className="search-bar" onSubmit={handleScan}>
        <input 
          type="text" 
          className="search-input" 
          placeholder="Enter target domain (e.g. example.com)..." 
          value={domain}
          onChange={(e) => setDomain(e.target.value)}
        />
        <button type="submit" className="search-button" disabled={loading}>
          {loading ? <div className="loader" /> : <Search size={20} />}
          {loading ? 'Scanning...' : 'Analyze'}
        </button>
      </form>

      {error && (
        <motion.div initial={{ opacity: 0 }} animate={{ opacity: 1 }} className="glass-panel" style={{ padding: '1rem', color: 'var(--danger)', textAlign: 'center', marginBottom: '2rem' }}>
          {error}
        </motion.div>
      )}

      {data && (
        <motion.div 
          initial={{ opacity: 0, y: 20 }} 
          animate={{ opacity: 1, y: 0 }} 
          transition={{ duration: 0.5 }}
        >
          <div className="dashboard-grid">
            <div className="widget glass-panel">
              <h3>Breach Probability</h3>
              <RiskGauge riskScore={data.risk_score_numeric ?? (data.breach_probability * 100)} riskLevel={data.risk_score} />
            </div>

            <div className="widget glass-panel">
              <h3>Annual Loss Expectancy</h3>
              <div className="loss-amount">
                {formatCurrency(data.expected_loss)}
              </div>
              <p style={{ color: 'var(--text-secondary)', fontSize: '0.9rem' }}>
                Estimated range:<br/> {formatCurrency(data.loss_range?.[0] || 0)} - {formatCurrency(data.loss_range?.[1] || 0)}
              </p>
            </div>
          </div>

          <div className="threats-section">
            <h2><ShieldAlert size={20} /> Identified Threats</h2>
            <div className="threat-grid">
              {data.threats?.map((threat, idx) => (
                <motion.div 
                  key={idx}
                  className="threat-card glass-panel"
                  initial={{ opacity: 0, scale: 0.95 }}
                  animate={{ opacity: 1, scale: 1 }}
                  transition={{ delay: idx * 0.1 }}
                >
                  <div className="threat-header">
                    <span className="mitre-badge">{threat.mitre_id || "Unknown"}</span>
                  </div>
                  <div className="threat-issue">{threat.issue}</div>
                  <div className="threat-vector"><Activity size={14} /> {threat.attack_vector}</div>
                </motion.div>
              ))}
              {(!data.threats || data.threats.length === 0) && (
                <div style={{ color: 'var(--text-secondary)' }}>No immediate threats identified.</div>
              )}
            </div>
          </div>
        </motion.div>
      )}
    </div>
  );
}

// Minimal Circular Gauge with Framer Motion Animation
function RiskGauge({ riskScore, riskLevel }) {
  const radius = 80;
  const circumference = 2 * Math.PI * radius;
  // riskScore is 0-100
  const percentage = Math.min(Math.max(riskScore, 0), 100) / 100;
  const strokeDashoffset = circumference - percentage * circumference;

  let colorClass = 'green';
  if (riskScore > 60) colorClass = 'red';
  else if (riskScore >= 30) colorClass = 'yellow';

  return (
    <div className="viz-container">
      <svg className="gauge-svg" viewBox="0 0 200 200">
        <circle 
          className="gauge-bg" 
          cx="100" cy="100" r={radius} 
        />
        <motion.circle 
          className={`gauge-progress ${colorClass}`}
          cx="100" cy="100" r={radius}
          strokeDasharray={circumference}
          initial={{ strokeDashoffset: circumference }}
          animate={{ strokeDashoffset }}
          transition={{ duration: 1.5, ease: "easeOut" }}
        />
      </svg>
      <div className="gauge-text">
        <div className="score">{riskScore.toFixed(0)}</div>
        {riskLevel && <div className="label">{riskLevel} Risk</div>}
      </div>
    </div>
  );
}
