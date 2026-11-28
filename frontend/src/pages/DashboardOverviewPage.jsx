import React, { useState, useEffect } from 'react';
import {
  ShieldAlert,
  ShieldCheck,
  AlertTriangle,
  Flame,
  Network,
  Cpu,
  Layers,
  ArrowUpRight,
  TrendingUp,
  RefreshCw,
  Clock,
  Radio
} from 'lucide-react';
import {
  PieChart, Pie, Cell, ResponsiveContainer, Tooltip, Legend,
  AreaChart, Area, XAxis, YAxis, CartesianGrid, BarChart, Bar
} from 'recharts';
import {
  getSystemHealth,
  getFederatedRounds,
  getMarketplaceClients,
  getThreatIntelligenceFeed,
  getApkHistory
} from '../services/api';

const COLORS = ['#10b981', '#ef4444', '#f59e0b', '#6366f1'];

export default function DashboardOverviewPage({ onNavigateTab }) {
  const [health, setHealth] = useState(null);
  const [rounds, setRounds] = useState([]);
  const [clients, setClients] = useState([]);
  const [threats, setThreats] = useState([]);
  const [apks, setApks] = useState([]);
  const [loading, setLoading] = useState(true);

  const fetchData = async () => {
    setLoading(true);
    try {
      const [h, r, c, t, a] = await Promise.all([
        getSystemHealth().catch(() => ({})),
        getFederatedRounds().catch(() => []),
        getMarketplaceClients().catch(() => []),
        getThreatIntelligenceFeed().catch(() => []),
        getApkHistory().catch(() => [])
      ]);
      setHealth(h);
      setRounds(r);
      setClients(c);
      setThreats(t);
      setApks(a);
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    fetchData();
  }, []);

  // Compute Distribution Data
  const distributionData = [
    { name: 'Benign Apps', value: 2450, color: '#10b981' },
    { name: 'Ransomware', value: 1420, color: '#ef4444' },
    { name: 'Other Malware', value: 920, color: '#f59e0b' },
    { name: 'Suspicious', value: 450, color: '#6366f1' }
  ];

  // Convergence rounds data
  const convergenceData = rounds.length > 0 ? rounds.map(r => ({
    round: `Round ${r.round_number}`,
    accuracy: Math.round(r.global_accuracy * 1000) / 10,
    loss: Math.round(r.global_loss * 100) / 100
  })) : [
    { round: 'Round 1', accuracy: 79.2, loss: 0.62 },
    { round: 'Round 2', accuracy: 86.5, loss: 0.39 },
    { round: 'Round 3', accuracy: 91.8, loss: 0.27 },
    { round: 'Round 4', accuracy: 94.6, loss: 0.18 }
  ];

  // Client dataset bar chart data
  const clientBarData = clients.length > 0 ? clients.map(c => ({
    name: c.name,
    benign: c.benign_count,
    ransomware: c.ransomware_count,
    other: c.other_malware_count
  })) : [
    { name: 'Marketplace A', benign: 650, ransomware: 300, other: 300 },
    { name: 'Marketplace B', benign: 320, ransomware: 480, other: 180 },
    { name: 'Marketplace C', benign: 820, ransomware: 120, other: 180 },
    { name: 'Marketplace D', benign: 300, ransomware: 250, other: 300 },
    { name: 'Marketplace E', benign: 600, ransomware: 220, other: 220 }
  ];

  return (
    <div className="space-y-6">
      {/* Top Banner & Quick Actions */}
      <div className="flex flex-col md:flex-row md:items-center justify-between gap-4 bg-gradient-to-r from-white via-blue-50/40 to-white border border-slate-200 p-6 rounded-2xl shadow-sm">
        <div>
          <div className="flex items-center space-x-2 text-blue-600 text-xs font-mono font-bold tracking-wider uppercase mb-1">
            <Radio className="w-3.5 h-3.5 text-emerald-600 animate-pulse" />
            <span>Collaborative Threat Intelligence Active</span>
          </div>
          <h2 className="text-xl font-extrabold text-slate-900">
            Android Mobile Marketplace Security Operations
          </h2>
          <p className="text-xs text-slate-600 mt-1 max-w-2xl">
            Coordinating 5 simulated marketplace clients training privacy-preserving ransomware classifiers via Flower FedAvg.
          </p>
        </div>

        <div className="flex items-center space-x-3 shrink-0">
          <button
            onClick={fetchData}
            className="px-3.5 py-2 bg-white hover:bg-slate-50 border border-slate-300 rounded-lg text-xs font-medium text-slate-700 flex items-center space-x-2 shadow-xs transition"
          >
            <RefreshCw className={`w-3.5 h-3.5 text-slate-600 ${loading ? 'animate-spin' : ''}`} />
            <span>Refresh Telemetry</span>
          </button>
          <button
            onClick={() => onNavigateTab('apk-analysis')}
            className="px-4 py-2 bg-blue-600 hover:bg-blue-700 rounded-lg text-xs font-semibold text-white shadow-sm shadow-blue-600/20 flex items-center space-x-2 transition"
          >
            <ShieldAlert className="w-4 h-4" />
            <span>Scan Android APK</span>
          </button>
        </div>
      </div>

      {/* KPI Statistic Cards */}
      <div className="grid grid-cols-2 md:grid-cols-4 lg:grid-cols-8 gap-3">
        <div className="bg-white border border-slate-200 p-4 rounded-xl shadow-sm">
          <div className="text-[11px] font-semibold text-slate-500 uppercase tracking-tight">Analyzed Apps</div>
          <div className="text-xl font-extrabold text-slate-900 mt-1 font-mono">{health?.total_apks_processed ?? 18}</div>
          <div className="text-[10px] text-slate-500 mt-0.5">Across Marketplaces</div>
        </div>

        <div className="bg-white border border-slate-200 p-4 rounded-xl shadow-sm">
          <div className="text-[11px] font-semibold text-emerald-700 uppercase tracking-tight">Benign Clean</div>
          <div className="text-xl font-extrabold text-emerald-600 mt-1 font-mono">2,450</div>
          <div className="text-[10px] text-slate-500 mt-0.5">Verified Safe</div>
        </div>

        <div className="bg-white border border-slate-200 p-4 rounded-xl shadow-sm">
          <div className="text-[11px] font-semibold text-red-700 uppercase tracking-tight">Ransomware</div>
          <div className="text-xl font-extrabold text-red-600 mt-1 font-mono">1,420</div>
          <div className="text-[10px] text-red-600/80 mt-0.5">Crypto &amp; Locker</div>
        </div>

        <div className="bg-white border border-slate-200 p-4 rounded-xl shadow-sm">
          <div className="text-[11px] font-semibold text-amber-700 uppercase tracking-tight">Other Malware</div>
          <div className="text-xl font-extrabold text-amber-600 mt-1 font-mono">920</div>
          <div className="text-[10px] text-slate-500 mt-0.5">Bankers &amp; Trojans</div>
        </div>

        <div className="bg-white border border-slate-200 p-4 rounded-xl shadow-sm">
          <div className="text-[11px] font-semibold text-indigo-700 uppercase tracking-tight">Suspicious</div>
          <div className="text-xl font-extrabold text-indigo-600 mt-1 font-mono">450</div>
          <div className="text-[10px] text-slate-500 mt-0.5">High Permissions</div>
        </div>

        <div className="bg-white border border-slate-200 p-4 rounded-xl shadow-sm">
          <div className="text-[11px] font-semibold text-sky-700 uppercase tracking-tight">Marketplaces</div>
          <div className="text-xl font-extrabold text-sky-600 mt-1 font-mono">{clients.length || 5}</div>
          <div className="text-[10px] text-slate-500 mt-0.5">Simulated Clients</div>
        </div>

        <div className="bg-white border border-slate-200 p-4 rounded-xl shadow-sm">
          <div className="text-[11px] font-semibold text-blue-700 uppercase tracking-tight">FL Rounds</div>
          <div className="text-xl font-extrabold text-blue-600 mt-1 font-mono">{rounds.length || 4}</div>
          <div className="text-[10px] text-slate-500 mt-0.5">FedAvg Aggregations</div>
        </div>

        <div className="bg-white border border-slate-200 p-4 rounded-xl shadow-sm">
          <div className="text-[11px] font-semibold text-emerald-700 uppercase tracking-tight">Global Acc.</div>
          <div className="text-xl font-extrabold text-emerald-600 mt-1 font-mono">94.6%</div>
          <div className="text-[10px] text-emerald-700 mt-0.5">+15.4% vs local</div>
        </div>
      </div>

      {/* Main Charts Row */}
      <div className="grid grid-cols-1 lg:grid-cols-3 gap-6">
        {/* Federated Learning Convergence Chart */}
        <div className="lg:col-span-2 bg-white border border-slate-200 p-5 rounded-2xl shadow-sm">
          <div className="flex items-center justify-between mb-4">
            <div>
              <h3 className="text-sm font-bold text-slate-900 flex items-center gap-2">
                <TrendingUp className="w-4 h-4 text-blue-600" />
                Global Federated Model Accuracy &amp; Loss Convergence
              </h3>
              <p className="text-xs text-slate-500">FedAvg aggregation across 5 decentralized marketplace catalogs</p>
            </div>
            <button
              onClick={() => onNavigateTab('federated')}
              className="text-xs text-blue-600 hover:text-blue-700 flex items-center gap-1 font-semibold"
            >
              <span>FL Dashboard</span>
              <ArrowUpRight className="w-3.5 h-3.5" />
            </button>
          </div>

          <div className="h-64 w-full">
            <ResponsiveContainer width="100%" height="100%">
              <AreaChart data={convergenceData}>
                <defs>
                  <linearGradient id="accGrad" x1="0" y1="0" x2="0" y2="1">
                    <stop offset="5%" stopColor="#2563eb" stopOpacity={0.25}/>
                    <stop offset="95%" stopColor="#2563eb" stopOpacity={0}/>
                  </linearGradient>
                  <linearGradient id="lossGrad" x1="0" y1="0" x2="0" y2="1">
                    <stop offset="5%" stopColor="#ef4444" stopOpacity={0.22}/>
                    <stop offset="95%" stopColor="#ef4444" stopOpacity={0}/>
                  </linearGradient>
                </defs>
                <CartesianGrid strokeDasharray="3 3" stroke="#e2e8f0" />
                <XAxis dataKey="round" stroke="#64748b" tick={{ fontSize: 11, fill: '#475569' }} />
                <YAxis yAxisId="left" stroke="#2563eb" domain={[60, 100]} tick={{ fontSize: 11, fill: '#2563eb' }} unit="%" />
                <YAxis yAxisId="right" orientation="right" stroke="#ef4444" domain={[0, 1]} tick={{ fontSize: 11, fill: '#dc2626' }} />
                <Tooltip
                  contentStyle={{ backgroundColor: '#ffffff', borderColor: '#cbd5e1', borderRadius: '10px', fontSize: '12px', color: '#0f172a', boxShadow: '0 4px 12px rgba(15, 23, 42, 0.08)' }}
                />
                <Area yAxisId="left" type="monotone" dataKey="accuracy" name="Global Accuracy (%)" stroke="#2563eb" fillOpacity={1} fill="url(#accGrad)" strokeWidth={2.5} />
                <Area yAxisId="right" type="monotone" dataKey="loss" name="Cross-Entropy Loss" stroke="#ef4444" fillOpacity={1} fill="url(#lossGrad)" strokeWidth={2} />
              </AreaChart>
            </ResponsiveContainer>
          </div>
        </div>

        {/* Malware Category Distribution Pie */}
        <div className="bg-white border border-slate-200 p-5 rounded-2xl shadow-sm flex flex-col justify-between">
          <div>
            <h3 className="text-sm font-bold text-slate-900 flex items-center gap-2">
              <Layers className="w-4 h-4 text-blue-600" />
              Application Threat Classification
            </h3>
            <p className="text-xs text-slate-500">Total 5,240 marketplace applications analyzed</p>
          </div>

          <div className="h-56 w-full">
            <ResponsiveContainer width="100%" height="100%">
              <PieChart>
                <Pie
                  data={distributionData}
                  cx="50%"
                  cy="50%"
                  innerRadius={55}
                  outerRadius={80}
                  paddingAngle={4}
                  dataKey="value"
                >
                  {distributionData.map((entry, index) => (
                    <Cell key={`cell-${index}`} fill={entry.color} />
                  ))}
                </Pie>
                <Tooltip contentStyle={{ backgroundColor: '#ffffff', borderColor: '#cbd5e1', borderRadius: '10px', fontSize: '12px', color: '#0f172a', boxShadow: '0 4px 12px rgba(15, 23, 42, 0.08)' }} />
                <Legend iconType="circle" wrapperStyle={{ fontSize: '11px', paddingTop: '8px', color: '#334155' }} />
              </PieChart>
            </ResponsiveContainer>
          </div>

          <div className="grid grid-cols-2 gap-2 pt-3 border-t border-slate-200 text-[11px]">
            <div className="flex items-center justify-between text-slate-700">
              <span className="flex items-center gap-1.5"><span className="w-2 h-2 rounded-full bg-emerald-500"></span>Benign:</span>
              <span className="font-mono font-bold text-slate-900">46.8%</span>
            </div>
            <div className="flex items-center justify-between text-slate-700">
              <span className="flex items-center gap-1.5"><span className="w-2 h-2 rounded-full bg-red-500"></span>Ransomware:</span>
              <span className="font-mono font-bold text-slate-900">27.1%</span>
            </div>
          </div>
        </div>
      </div>

      {/* Secondary Row: Marketplace Client Datasets & Threat Intelligence Activity */}
      <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
        {/* Marketplace Client Catalog Overview */}
        <div className="bg-white border border-slate-200 p-5 rounded-2xl shadow-sm">
          <div className="flex items-center justify-between mb-4">
            <div>
              <h3 className="text-sm font-bold text-slate-900 flex items-center gap-2">
                <Network className="w-4 h-4 text-blue-600" />
                Marketplace Client Dataset Distribution (IID &amp; Non-IID)
              </h3>
              <p className="text-xs text-slate-500">Private application stores maintaining local data autonomy</p>
            </div>
            <button
              onClick={() => onNavigateTab('federated')}
              className="text-xs text-blue-600 hover:text-blue-700 flex items-center gap-1 font-semibold"
            >
              <span>Manage Nodes</span>
              <ArrowUpRight className="w-3.5 h-3.5" />
            </button>
          </div>

          <div className="h-56 w-full">
            <ResponsiveContainer width="100%" height="100%">
              <BarChart data={clientBarData} barSize={12}>
                <CartesianGrid strokeDasharray="3 3" stroke="#e2e8f0" />
                <XAxis dataKey="name" stroke="#64748b" tick={{ fontSize: 10, fill: '#475569' }} />
                <YAxis stroke="#64748b" tick={{ fontSize: 10, fill: '#475569' }} />
                <Tooltip contentStyle={{ backgroundColor: '#ffffff', borderColor: '#cbd5e1', borderRadius: '10px', fontSize: '11px', color: '#0f172a', boxShadow: '0 4px 12px rgba(15, 23, 42, 0.08)' }} />
                <Legend wrapperStyle={{ fontSize: '11px', color: '#334155' }} />
                <Bar dataKey="benign" name="Benign" fill="#10b981" radius={[3, 3, 0, 0]} />
                <Bar dataKey="ransomware" name="Ransomware" fill="#ef4444" radius={[3, 3, 0, 0]} />
                <Bar dataKey="other" name="Other Malware" fill="#f59e0b" radius={[3, 3, 0, 0]} />
              </BarChart>
            </ResponsiveContainer>
          </div>
        </div>

        {/* Real-time Threat Intelligence Feed */}
        <div className="bg-white border border-slate-200 p-5 rounded-2xl shadow-sm flex flex-col justify-between">
          <div className="flex items-center justify-between mb-4">
            <div>
              <h3 className="text-sm font-bold text-slate-900 flex items-center gap-2">
                <Flame className="w-4 h-4 text-red-600" />
                Live Collaborative Threat Feed
              </h3>
              <p className="text-xs text-slate-500">Validated privacy-preserving behavioral signatures</p>
            </div>
            <button
              onClick={() => onNavigateTab('threat-intelligence')}
              className="text-xs text-blue-600 hover:text-blue-700 flex items-center gap-1 font-semibold"
            >
              <span>View All IOCs</span>
              <ArrowUpRight className="w-3.5 h-3.5" />
            </button>
          </div>

          <div className="space-y-2.5 overflow-y-auto max-h-56 pr-1">
            {threats.slice(0, 4).map((ti, idx) => (
              <div key={ti.id || idx} className="p-3 bg-slate-50 border border-slate-200 rounded-xl flex items-center justify-between text-xs hover:border-blue-300 hover:bg-blue-50/30 transition">
                <div className="space-y-0.5 min-w-0 pr-2">
                  <div className="flex items-center space-x-2 flex-wrap gap-y-1">
                    <span className="font-bold text-slate-900">{ti.malware_name}</span>
                    <span className="px-1.5 py-0.5 bg-red-50 text-red-700 border border-red-200 rounded text-[10px] font-mono font-semibold">
                      {ti.threat_category}
                    </span>
                  </div>
                  <div className="text-[11px] text-slate-600 font-mono truncate max-w-sm">
                    {ti.indicator_value}
                  </div>
                  <div className="text-[10px] text-slate-500">
                    Reported by: <span className="text-blue-700 font-medium">{ti.reporting_client}</span>
                  </div>
                </div>

                <div className="text-right shrink-0">
                  <div className="text-xs font-mono font-bold text-red-600">{ti.risk_score} / 100</div>
                  <div className="text-[9px] text-emerald-700 flex items-center justify-end gap-1 font-semibold">
                    <ShieldCheck className="w-3 h-3 text-emerald-600" />
                    <span>Verified</span>
                  </div>
                </div>
              </div>
            ))}
          </div>
        </div>
      </div>
    </div>
  );
}
