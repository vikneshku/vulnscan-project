import React, { useState } from 'react';
import { Shield, AlertTriangle, CheckCircle, RefreshCw, AlertCircle } from 'lucide-react';

const API_BASE_URL = "https://vulnscan-project.onrender.com";

function App() {
  const [url, setUrl] = useState('');
  const [loading, setLoading] = useState(false);
  const [report, setReport] = useState(null);
  const [error, setError] = useState('');

  const handleScanSubmit = async (e) => {
    e.preventDefault();
    if (!url) return;
    
    setLoading(true);
    setError('');
    setReport(null);

    try {
      const response = await fetch(`${API_BASE_URL}/api/scan`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ url })
      });
      
      const data = await response.json();
      if (data.status === 'completed') {
        setReport(data.results);
      } else {
        setError('Scanning engine failed to evaluate the target domain.');
      }
    } catch (err) {
      setError('Could not establish a connection to the backend analysis engine.');
    } finally {
      setLoading(false);
    }
  };

  return (
    <div style={{ fontFamily: 'sans-serif', backgroundColor: '#f3f4f6', minHeight: '100vh', padding: '20px' }}>
      
      {/* Disclaimer Banner */}
      <div style={{ backgroundColor: '#fef3c7', borderLeft: '4px solid #d97706', padding: '15px', marginBottom: '30px', borderRadius: '4px' }}>
        <div style={{ display: 'flex', alignItems: 'center' }}>
          <AlertTriangle style={{ color: '#d97706', marginRight: '10px' }} />
          <p style={{ margin: 0, color: '#92400e', fontWeight: 'bold' }}>
            Disclaimer: Only scan websites you own. This tool performs passive analysis only.
          </p>
        </div>
      </div>

      <header style={{ textAlign: 'center', marginBottom: '40px' }}>
        <h1 style={{ color: '#1e3a8a', display: 'flex', justifyContent: 'center', alignItems: 'center', gap: '10px' }}>
          <Shield size={36} /> VulnScan Lite
        </h1>
        <p style={{ color: '#4b5563' }}>On-Demand Passive Web Vulnerability Scanner</p>
      </header>

      <main style={{ maxWidth: '800px', margin: '0 auto' }}>
        <form onSubmit={handleScanSubmit} style={{ display: 'flex', gap: '10px', marginBottom: '30px' }}>
          <input 
            type="text" 
            placeholder="e.g., google.com" 
            value={url}
            onChange={(e) => setUrl(e.target.value)}
            disabled={loading}
            style={{ flex: 1, padding: '12px', border: '1px solid #d1d5db', borderRadius: '6px', fontSize: '16px' }}
          />
          <button 
            type="submit" 
            disabled={loading}
            style={{ backgroundColor: '#2563eb', color: 'white', border: 'none', padding: '12px 24px', borderRadius: '6px', cursor: 'pointer', fontSize: '16px', display: 'flex', alignItems: 'center', gap: '8px' }}
          >
            {loading ? 'Running...' : 'Scan Target'}
          </button>
        </form>

        {error && (
          <div style={{ backgroundColor: '#fee2e2', color: '#991b1b', padding: '15px', borderRadius: '6px', marginBottom: '20px' }}>
            {error}
          </div>
        )}

        {loading && (
          <div style={{ textAlign: 'center', padding: '40px' }}>
            <RefreshCw size={48} style={{ animation: 'spin 2s linear infinite', color: '#2563eb' }} />
            <p style={{ marginTop: '15px', color: '#4b5563' }}>Analyzing security parameters passively...</p>
          </div>
        )}

        {report && (
          <div>
            {/* Score Profile */}
            <div style={{ backgroundColor: 'white', padding: '30px', borderRadius: '8px', boxShadow: '0 4px 6px -1px rgba(0,0,0,0.1)', display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginBottom: '30px' }}>
              <div>
                <h2 style={{ margin: '0 0 10px 0', color: '#111827' }}>Target Security Profile</h2>
                <p style={{ margin: 0, color: '#6b7280' }}>URL: <strong>{report.url}</strong></p>
                <p style={{ margin: '5px 0 0 0', color: '#6b7280' }}>Time: {report.scan_time}</p>
              </div>
              <div style={{ textAlign: 'center', backgroundColor: report.score >= 70 ? '#ecfdf5' : '#fef2f2', padding: '20px 40px', borderRadius: '50%', border: `4px solid ${report.score >= 70 ? '#10b981' : '#ef4444'}` }}>
                <span style={{ fontSize: '48px', fontWeight: 'bold', color: report.score >= 70 ? '#065f46' : '#991b1b' }}>{report.grade}</span>
                <div style={{ fontSize: '14px', color: '#6b7280' }}>Score: {report.score}/100</div>
              </div>
            </div>

            {/* Failed Checks */}
            <h3 style={{ color: '#1f2937' }}>Failed Checks & Remediation Details</h3>
            {report.failed.length === 0 ? (
              <p style={{ color: '#10b981', fontWeight: 'bold', marginBottom: '30px' }}>✓ No vulnerability indicators or exposure markers identified.</p>
            ) : (
              <div style={{ display: 'flex', flexDirection: 'column', gap: '15px', marginBottom: '30px' }}>
                {report.failed.map((item, index) => (
                  <div key={index} style={{ backgroundColor: '#fffaf0', border: '1px solid #feebc8', borderRadius: '6px', padding: '15px' }}>
                    <div style={{ display: 'flex', alignItems: 'center', gap: '8px', color: '#dd6b20', fontWeight: 'bold', marginBottom: '5px' }}>
                      <AlertCircle size={18} /> {item.check}
                    </div>
                    <p style={{ margin: '0 0 10px 0', color: '#4a5568' }}>{item.message}</p>
                    <div style={{ backgroundColor: '#2d3748', color: '#a0aec0', padding: '10px', borderRadius: '4px', fontFamily: 'monospace', fontSize: '13px' }}>
                      <strong style={{ color: '#f7fafc' }}>How to Fix:</strong> {item.fix}
                    </div>
                  </div>
                ))}
              </div>
            )}

            {/* Passed Checks */}
            <h3 style={{ color: '#1f2937' }}>Passed Verification Parameters</h3>
            <div style={{ display: 'flex', flexDirection: 'column', gap: '10px' }}>
              {report.passed.map((item, index) => (
                <div key={index} style={{ backgroundColor: 'white', border: '1px solid #e5e7eb', borderRadius: '6px', padding: '15px', display: 'flex', alignItems: 'center', gap: '10px' }}>
                  <CheckCircle style={{ color: '#10b981' }} size={20} />
                  <div>
                    <strong style={{ color: '#374151' }}>{item.check}</strong> — <span style={{ color: '#6b7280' }}>{item.message}</span>
                  </div>
                </div>
              ))}
            </div>
          </div>
        )}
      </main>

      <style>{`
        @keyframes spin {
          from { transform: rotate(0deg); }
          to { transform: rotate(360deg); }
        }
      `}</style>
    </div>
  );
}

export default App;