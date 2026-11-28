import React, { useState, useEffect } from 'react';
import {
  Share2,
  Plus,
  ShieldCheck,
  AlertTriangle,
  Filter,
  CheckCircle2,
  Lock,
  Globe,
  Radio,
  Clock,
  Layers,
  ArrowRight
} from 'lucide-react';
import {
  getThreatIntelligenceFeed,
  submitThreatIntelligence,
  getMarketplaceClients
} from '../services/api';

export default function ThreatIntelligencePage() {
  const [threats, setThreats] = useState([]);
  const [clients, setClients] = useState([]);
  const [loading, setLoading] = useState(false);
  const [selectedCategory, setSelectedCategory] = useState('');
  const [selectedClient, setSelectedClient] = useState('');
  const [showModal, setShowModal] = useState(false);

  // Form state
  const [malwareName, setMalwareName] = useState('');
  const [threatCategory, setThreatCategory] = useState('Crypto Ransomware');
  const [iocType, setIocType] = useState('Behavioral_Sequence');
  const [indicatorValue, setIndicatorValue] = useState('');
  const [riskScore, setRiskScore] = useState(88.0);
  const [reportingClient, setReportingClient] = useState('Marketplace A');
  const [formError, setFormError] = useState(null);

  const fetchThreats = async () => {
    setLoading(true);
    try {
      const params = {};
      if (selectedCategory) params.category = selectedCategory;
      if (selectedClient) params.client = selectedClient;
      const res = await getThreatIntelligenceFeed(params);
      setThreats(res);
    } catch {} finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    fetchThreats();
    getMarketplaceClients().then(setClients).catch(() => {});
  }, [selectedCategory, selectedClient]);

  const handleSubmit = async (e) => {
    e.preventDefault();
    setFormError(null);
    try {
      await submitThreatIntelligence({
        malware_name: malwareName,
        threat_category: threatCategory,
        ioc_type: iocType,
        indicator_value: indicatorValue,
        risk_score: Number(riskScore),
        reporting_client: reportingClient,
        detection_patterns: [
          'Static disassembly verification',
          'Corroborated dynamic behavioral signature',
          'Distributed across participating marketplace network'
        ]
      });

      setShowModal(false);
      // Reset form
      setMalwareName('');
      setIndicatorValue('');
      fetchThreats();
    } catch (err) {
      setFormError(err.message || 'Validation error while submitting threat indicator.');
    }
  };

  return (
    <div className="space-y-6">
      {/* Header */}
      <div className="flex flex-col md:flex-row md:items-center justify-between gap-4 bg-white border border-slate-200 p-6 rounded-2xl shadow-sm">
        <div>
          <div className="flex items-center space-x-2 text-blue-600 text-xs font-mono font-bold tracking-wider uppercase mb-1">
            <Radio className="w-3.5 h-3.5 text-blue-600 animate-pulse" />
            <span>Decentralized Marketplace Intelligence Sharing</span>
          </div>
          <h2 className="text-xl font-extrabold text-slate-900 flex items-center gap-2">
            <Share2 className="w-5 h-5 text-blue-600" />
            Collaborative Android Threat Intelligence Feed
          </h2>
          <p className="text-xs text-slate-600 mt-1 max-w-3xl">
            Allows participating mobile marketplaces to distribute verified ransomware indicators of compromise (IOCs) and behavioral sequences without sharing proprietary catalog datasets.
          </p>
        </div>

        <button
          onClick={() => setShowModal(true)}
          className="px-4 py-2.5 bg-blue-600 hover:bg-blue-700 text-white rounded-xl text-xs font-bold flex items-center space-x-2 shadow-sm shadow-blue-600/20 transition shrink-0"
        >
          <Plus className="w-4 h-4" />
          <span>Publish Threat Indicator</span>
        </button>
      </div>

      {/* Filter Toolbar */}
      <div className="bg-white border border-slate-200 p-4 rounded-xl shadow-sm flex flex-wrap items-center justify-between gap-4 text-xs">
        <div className="flex flex-wrap items-center gap-3">
          <div className="flex items-center space-x-2">
            <Filter className="w-4 h-4 text-slate-500" />
            <span className="text-slate-700 font-semibold">Filter Feed:</span>
          </div>

          <select
            value={selectedCategory}
            onChange={(e) => setSelectedCategory(e.target.value)}
            className="bg-slate-50 border border-slate-300 text-xs text-slate-800 rounded-lg px-3 py-1.5 focus:outline-none focus:border-blue-600"
          >
            <option value="">All Threat Categories</option>
            <option value="Crypto Ransomware">Crypto Ransomware</option>
            <option value="LockScreen Ransomware">LockScreen Ransomware</option>
            <option value="Hybrid Crypto/Locker">Hybrid Crypto/Locker</option>
            <option value="Scareware Ransomware">Scareware Ransomware</option>
            <option value="Banking Trojan with Ransom Component">Banking Trojan with Ransom Component</option>
          </select>

          <select
            value={selectedClient}
            onChange={(e) => setSelectedClient(e.target.value)}
            className="bg-slate-50 border border-slate-300 text-xs text-slate-800 rounded-lg px-3 py-1.5 focus:outline-none focus:border-blue-600"
          >
            <option value="">All Reporting Marketplaces</option>
            <option value="Marketplace A">Marketplace A</option>
            <option value="Marketplace B">Marketplace B</option>
            <option value="Marketplace C">Marketplace C</option>
            <option value="Marketplace D">Marketplace D</option>
            <option value="Marketplace E">Marketplace E</option>
          </select>
        </div>

        <div className="text-slate-500 text-xs font-mono">
          Showing <span className="text-slate-900 font-bold">{threats.length}</span> validated threat indicators
        </div>
      </div>

      {/* Threat Records Table */}
      <div className="bg-white border border-slate-200 rounded-2xl overflow-hidden shadow-sm">
        <div className="overflow-x-auto">
          <table className="w-full text-left text-xs">
            <thead className="bg-slate-50 text-slate-600 uppercase font-mono text-[10px] border-b border-slate-200">
              <tr>
                <th className="py-3 px-4">Threat ID</th>
                <th className="py-3 px-4">Malware Strain</th>
                <th className="py-3 px-4">Taxonomy</th>
                <th className="py-3 px-4">Indicator / Behavioral Pattern</th>
                <th className="py-3 px-4">Reporting Node</th>
                <th className="py-3 px-4">Risk Score</th>
                <th className="py-3 px-4">Validation</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-200 font-mono">
              {threats.length > 0 ? (
                threats.map((t) => (
                  <tr key={t.id} className="hover:bg-slate-50 transition text-slate-700">
                    <td className="py-3 px-4 font-bold text-blue-600">{t.threat_id}</td>
                    <td className="py-3 px-4 font-sans font-bold text-slate-900">{t.malware_name}</td>
                    <td className="py-3 px-4">
                      <span className="px-2 py-0.5 rounded text-[10px] bg-red-50 text-red-700 border border-red-200 font-semibold">
                        {t.threat_category}
                      </span>
                    </td>
                    <td className="py-3 px-4 max-w-xs truncate text-[11px] text-slate-600 font-mono" title={t.indicator_value}>
                      {t.indicator_value}
                    </td>
                    <td className="py-3 px-4 text-blue-700 font-medium">{t.reporting_client}</td>
                    <td className="py-3 px-4 font-bold text-red-600">{t.risk_score} / 100</td>
                    <td className="py-3 px-4 font-sans">
                      <span className="flex items-center gap-1 text-[11px] text-emerald-700 font-semibold">
                        <ShieldCheck className="w-3.5 h-3.5 text-emerald-600" />
                        {t.validated ? 'Verified' : 'Pending'}
                      </span>
                    </td>
                  </tr>
                ))
              ) : (
                <tr>
                  <td colSpan="7" className="py-8 text-center text-slate-500 font-sans">
                    {loading ? 'Loading threat intelligence feed...' : 'No threat intelligence records match the selected filters.'}
                  </td>
                </tr>
              )}
            </tbody>
          </table>
        </div>
      </div>

      {/* Modal: Publish Threat Indicator */}
      {showModal && (
        <div className="fixed inset-0 z-50 flex items-center justify-center p-4 bg-slate-900/40 backdrop-blur-xs">
          <div className="bg-white border border-slate-200 w-full max-w-lg p-6 rounded-2xl shadow-2xl space-y-5">
            <div className="flex items-center justify-between border-b border-slate-200 pb-3">
              <h3 className="text-base font-bold text-slate-900 flex items-center gap-2">
                <Share2 className="w-4 h-4 text-blue-600" />
                Publish Verified Threat Intelligence
              </h3>
              <button
                onClick={() => setShowModal(false)}
                className="text-slate-400 hover:text-slate-900 text-xs font-mono p-1 rounded hover:bg-slate-100"
              >
                ✕
              </button>
            </div>

            {/* Privacy Warning */}
            <div className="p-3 bg-blue-50 border border-blue-200 rounded-xl text-xs text-blue-800">
              <span className="font-bold">Privacy Sanitation Guard:</span> Never submit raw APK binaries or customer data. Only abstracted API sequences, permissions, and behavioral patterns are accepted.
            </div>

            {formError && (
              <div className="p-3 bg-red-50 border border-red-200 rounded-lg text-red-700 text-xs">
                {formError}
              </div>
            )}

            <form onSubmit={handleSubmit} className="space-y-4 text-xs">
              <div>
                <label className="block text-slate-700 font-semibold mb-1">Malware Family / Name</label>
                <input
                  type="text"
                  required
                  value={malwareName}
                  onChange={(e) => setMalwareName(e.target.value)}
                  placeholder="Android.Ransom.SimpleLocker.Variant"
                  className="w-full bg-slate-50 border border-slate-300 rounded-lg px-3 py-2 text-slate-900 focus:bg-white focus:outline-none focus:border-blue-600 focus:ring-2 focus:ring-blue-500/20"
                />
              </div>

              <div className="grid grid-cols-2 gap-3">
                <div>
                  <label className="block text-slate-700 font-semibold mb-1">Threat Category</label>
                  <select
                    value={threatCategory}
                    onChange={(e) => setThreatCategory(e.target.value)}
                    className="w-full bg-slate-50 border border-slate-300 rounded-lg px-3 py-2 text-slate-900 focus:bg-white focus:outline-none focus:border-blue-600"
                  >
                    <option value="Crypto Ransomware">Crypto Ransomware</option>
                    <option value="LockScreen Ransomware">LockScreen Ransomware</option>
                    <option value="Hybrid Crypto/Locker">Hybrid Crypto/Locker</option>
                    <option value="Scareware Ransomware">Scareware Ransomware</option>
                    <option value="Banking Trojan with Ransom Component">Banking Trojan with Ransom</option>
                  </select>
                </div>

                <div>
                  <label className="block text-slate-700 font-semibold mb-1">Reporting Marketplace</label>
                  <select
                    value={reportingClient}
                    onChange={(e) => setReportingClient(e.target.value)}
                    className="w-full bg-slate-50 border border-slate-300 rounded-lg px-3 py-2 text-slate-900 focus:bg-white focus:outline-none focus:border-blue-600"
                  >
                    <option value="Marketplace A">Marketplace A</option>
                    <option value="Marketplace B">Marketplace B</option>
                    <option value="Marketplace C">Marketplace C</option>
                    <option value="Marketplace D">Marketplace D</option>
                    <option value="Marketplace E">Marketplace E</option>
                  </select>
                </div>
              </div>

              <div>
                <label className="block text-slate-700 font-semibold mb-1">IOC Type</label>
                <select
                  value={iocType}
                  onChange={(e) => setIocType(e.target.value)}
                  className="w-full bg-slate-50 border border-slate-300 rounded-lg px-3 py-2 text-slate-900 focus:bg-white focus:outline-none focus:border-blue-600"
                >
                  <option value="Behavioral_Sequence">Behavioral Sequence</option>
                  <option value="Intent_Permission_Abuse">Intent &amp; Permission Abuse</option>
                  <option value="API_Pattern">API Call Sequence</option>
                  <option value="Network_TOR_Beacon">Network Beacon / Rendezvous</option>
                </select>
              </div>

              <div>
                <label className="block text-slate-700 font-semibold mb-1">Indicator Value / Behavioral Pattern</label>
                <textarea
                  rows="3"
                  required
                  value={indicatorValue}
                  onChange={(e) => setIndicatorValue(e.target.value)}
                  placeholder="Cipher.getInstance('AES/CBC/PKCS5Padding') + File.renameTo(*.wncry) + high_entropy_write"
                  className="w-full bg-slate-50 border border-slate-300 rounded-lg p-3 text-slate-900 font-mono text-xs focus:bg-white focus:outline-none focus:border-blue-600 focus:ring-2 focus:ring-blue-500/20"
                ></textarea>
              </div>

              <div>
                <label className="block text-slate-700 font-semibold mb-1">Risk Score (0 - 100): {riskScore}</label>
                <input
                  type="range"
                  min="50"
                  max="100"
                  value={riskScore}
                  onChange={(e) => setRiskScore(e.target.value)}
                  className="w-full h-1.5 bg-slate-200 rounded-lg appearance-none cursor-pointer accent-red-600"
                />
              </div>

              <div className="flex items-center justify-end space-x-3 pt-3 border-t border-slate-200">
                <button
                  type="button"
                  onClick={() => setShowModal(false)}
                  className="px-4 py-2 bg-slate-100 hover:bg-slate-200 text-slate-700 font-semibold rounded-lg transition"
                >
                  Cancel
                </button>
                <button
                  type="submit"
                  className="px-4 py-2 bg-blue-600 hover:bg-blue-700 text-white font-bold rounded-lg shadow-sm shadow-blue-600/20 transition"
                >
                  Broadcast Verified Indicator
                </button>
              </div>
            </form>
          </div>
        </div>
      )}
    </div>
  );
}
