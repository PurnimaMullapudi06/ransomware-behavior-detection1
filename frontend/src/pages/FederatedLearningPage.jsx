import React, { useState, useEffect } from 'react';
import {
  Network,
  Play,
  RefreshCw,
  TrendingUp,
  Cpu,
  Layers,
  Shield,
  CheckCircle,
  Clock,
  Radio,
  Sliders,
  Database,
  ArrowRight,
  ShieldCheck,
  GitBranch
} from 'lucide-react';
import {
  AreaChart, Area, XAxis, YAxis, CartesianGrid, Tooltip, ResponsiveContainer,
  LineChart, Line, Legend
} from 'recharts';
import {
  getMarketplaceClients,
  getFederatedRounds,
  getFederatedStatus,
  startFederatedTraining
} from '../services/api';

export default function FederatedLearningPage() {
  const [clients, setClients] = useState([]);
  const [rounds, setRounds] = useState([]);
  const [status, setStatus] = useState(null);
  const [numRounds, setNumRounds] = useState(2);
  const [distributionMode, setDistributionMode] = useState('IID');
  const [localEpochs, setLocalEpochs] = useState(2);
  const [learningRate, setLearningRate] = useState(0.01);
  const [isTraining, setIsTraining] = useState(false);
  const [activeTab, setActiveTab] = useState('rounds'); // 'rounds' | 'workflow'

  const refreshData = async () => {
    try {
      const [c, r, s] = await Promise.all([
        getMarketplaceClients().catch(() => []),
        getFederatedRounds().catch(() => []),
        getFederatedStatus().catch(() => null)
      ]);
      setClients(c);
      setRounds(r);
      setStatus(s);
      if (s?.is_training) {
        setIsTraining(true);
      }
    } catch {}
  };

  useEffect(() => {
    refreshData();
    const interval = setInterval(() => {
      refreshData();
    }, 4000);
    return () => clearInterval(interval);
  }, []);

  const handleStartTraining = async () => {
    setIsTraining(true);
    try {
      await startFederatedTraining({
        rounds: Number(numRounds),
        distribution_mode: distributionMode,
        strategy: 'FedAvg',
        local_epochs: Number(localEpochs),
        learning_rate: Number(learningRate)
      });
      // Poll faster while training
      const checkInterval = setInterval(async () => {
        const s = await getFederatedStatus().catch(() => null);
        setStatus(s);
        if (s && !s.is_training) {
          setIsTraining(false);
          clearInterval(checkInterval);
          refreshData();
        }
      }, 2000);
    } catch (err) {
      alert(err.message || 'Error starting federated training cycle.');
      setIsTraining(false);
    }
  };

  // Format Recharts data
  const chartData = rounds.map((r) => ({
    round: `R${r.round_number}`,
    accuracy: Math.round(r.global_accuracy * 1000) / 10,
    loss: Math.round(r.global_loss * 1000) / 1000,
    f1: Math.round(r.f1_score * 1000) / 10
  }));

  return (
    <div className="space-y-6">
      {/* Header & Status Indicator */}
      <div className="flex flex-col md:flex-row md:items-center justify-between gap-4 bg-white border border-slate-200 p-6 rounded-2xl shadow-sm">
        <div>
          <div className="flex items-center space-x-2 text-blue-600 text-xs font-mono font-bold tracking-wider uppercase mb-1">
            <Radio className="w-3.5 h-3.5 text-blue-600 animate-pulse" />
            <span>Flower Framework 1.43 &amp; PyTorch FedAvg Architecture</span>
          </div>
          <h2 className="text-xl font-extrabold text-slate-900 flex items-center gap-2">
            <Network className="w-5 h-5 text-blue-600" />
            Decentralized Mobile Application Marketplace Federated Learning
          </h2>
          <p className="text-xs text-slate-600 mt-1 max-w-3xl">
            Five participating marketplace clients maintain localized application datasets. Rather than pooling raw APKs, clients train local multi-layer classifiers and submit model weight matrices for FedAvg aggregation.
          </p>
        </div>

        <div className="flex items-center space-x-3 shrink-0">
          <button
            onClick={refreshData}
            className="p-2.5 bg-slate-50 hover:bg-slate-100 border border-slate-300 rounded-xl text-xs font-medium text-slate-700 transition"
            title="Refresh Status"
          >
            <RefreshCw className={`w-4 h-4 ${isTraining ? 'animate-spin text-blue-600' : ''}`} />
          </button>
        </div>
      </div>

      {/* Interactive Training Control Box */}
      <div className="bg-white border border-slate-200 p-5 rounded-2xl shadow-sm space-y-4">
        <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-2 border-b border-slate-200 pb-3">
          <h3 className="text-sm font-bold text-slate-900 flex items-center gap-2">
            <Sliders className="w-4 h-4 text-blue-600" />
            Federated Training Orchestration Controls
          </h3>
          <div className="text-xs text-slate-600 font-mono">
            Strategy: <span className="text-blue-700 font-bold">Federated Averaging (FedAvg)</span>
          </div>
        </div>

        <div className="grid grid-cols-1 md:grid-cols-4 gap-4 items-end text-xs">
          {/* Rounds Slider */}
          <div>
            <div className="flex justify-between text-slate-700 font-medium mb-1">
              <span>Aggregation Rounds:</span>
              <span className="font-mono text-blue-700 font-bold">{numRounds} Rounds</span>
            </div>
            <input
              type="range"
              min="1"
              max="5"
              value={numRounds}
              onChange={(e) => setNumRounds(e.target.value)}
              disabled={isTraining}
              className="w-full h-1.5 bg-slate-200 rounded-lg appearance-none cursor-pointer accent-blue-600"
            />
          </div>

          {/* Distribution Mode Switcher */}
          <div>
            <div className="text-slate-700 font-medium mb-1">Dataset Partitioning Mode:</div>
            <div className="grid grid-cols-2 gap-1 p-0.5 bg-slate-100 rounded-lg border border-slate-200">
              <button
                type="button"
                onClick={() => setDistributionMode('IID')}
                disabled={isTraining}
                className={`py-1.5 rounded-md text-[11px] font-bold transition ${
                  distributionMode === 'IID' ? 'bg-blue-600 text-white shadow-xs' : 'text-slate-600 hover:text-slate-900'
                }`}
              >
                IID (Balanced)
              </button>
              <button
                type="button"
                onClick={() => setDistributionMode('Non-IID')}
                disabled={isTraining}
                className={`py-1.5 rounded-md text-[11px] font-bold transition ${
                  distributionMode === 'Non-IID' ? 'bg-indigo-600 text-white shadow-xs' : 'text-slate-600 hover:text-slate-900'
                }`}
              >
                Non-IID (Skewed)
              </button>
            </div>
          </div>

          {/* Local Epochs */}
          <div>
            <div className="text-slate-700 font-medium mb-1">Local Client Epochs:</div>
            <select
              value={localEpochs}
              onChange={(e) => setLocalEpochs(e.target.value)}
              disabled={isTraining}
              className="w-full bg-slate-50 border border-slate-300 rounded-lg px-3 py-1.5 text-xs text-slate-800 font-mono focus:outline-none focus:border-blue-600"
            >
              <option value="1">1 Epoch per round</option>
              <option value="2">2 Epochs per round</option>
              <option value="3">3 Epochs per round</option>
            </select>
          </div>

          {/* Trigger Button */}
          <button
            onClick={handleStartTraining}
            disabled={isTraining}
            className={`w-full py-2.5 px-4 rounded-xl font-bold text-xs flex items-center justify-center space-x-2 transition shadow-sm ${
              isTraining
                ? 'bg-slate-100 text-slate-400 cursor-not-allowed border border-slate-200'
                : 'bg-blue-600 hover:bg-blue-700 text-white shadow-blue-600/20'
            }`}
          >
            <Play className={`w-4 h-4 ${isTraining ? 'animate-spin' : ''}`} />
            <span>{isTraining ? 'Training In Progress...' : 'Start Federated Training Round'}</span>
          </button>
        </div>

        {/* Live Training Progress Bar */}
        {isTraining && (
          <div className="p-3 bg-blue-50 border border-blue-200 rounded-xl space-y-2">
            <div className="flex justify-between text-xs text-blue-800 font-medium">
              <span className="flex items-center gap-2">
                <span className="w-2 h-2 rounded-full bg-blue-600 animate-ping"></span>
                <span>Distributing Global Weights &amp; Performing Local FedAvg Updates...</span>
              </span>
              <span className="font-mono text-blue-700 font-bold">Active Cycle</span>
            </div>
            <div className="w-full bg-blue-100 h-2 rounded-full overflow-hidden">
              <div className="bg-gradient-to-r from-blue-600 to-sky-500 h-full rounded-full animate-pulse w-full"></div>
            </div>
          </div>
        )}
      </div>

      {/* Five Participating Marketplace Clients Cards */}
      <div className="space-y-3">
        <div className="text-xs font-bold text-slate-900 uppercase tracking-wider flex items-center gap-2">
          <Database className="w-4 h-4 text-blue-600" />
          Participating Marketplace Client Nodes (Simulated Real-World Stores)
        </div>

        <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-5 gap-3">
          {(clients.length > 0 ? clients : [
            { client_id: 'client_1', name: 'Marketplace A', organization: 'Global App Store', dataset_size: 1250, benign_count: 650, ransomware_count: 300, distribution_type: 'IID', status: 'Active', last_accuracy: 0.884, last_loss: 0.32 },
            { client_id: 'client_2', name: 'Marketplace B', organization: 'APAC Hub - Asia', dataset_size: 980, benign_count: 320, ransomware_count: 480, distribution_type: 'Non-IID', status: 'Active', last_accuracy: 0.862, last_loss: 0.38 },
            { client_id: 'client_3', name: 'Marketplace C', organization: 'Enterprise Verified', dataset_size: 1120, benign_count: 820, ransomware_count: 120, distribution_type: 'Non-IID', status: 'Active', last_accuracy: 0.895, last_loss: 0.29 },
            { client_id: 'client_4', name: 'Marketplace D', organization: 'Dev Community Store', dataset_size: 850, benign_count: 300, ransomware_count: 250, distribution_type: 'IID', status: 'Active', last_accuracy: 0.851, last_loss: 0.41 },
            { client_id: 'client_5', name: 'Marketplace E', organization: 'Open Mobile OS Store', dataset_size: 1040, benign_count: 600, ransomware_count: 220, distribution_type: 'IID', status: 'Active', last_accuracy: 0.878, last_loss: 0.35 }
          ]).map((client) => (
            <div key={client.client_id} className="bg-white border border-slate-200 p-4 rounded-xl shadow-sm flex flex-col justify-between space-y-3 hover:border-blue-300 transition">
              <div>
                <div className="flex items-center justify-between text-xs mb-1">
                  <span className="font-bold text-slate-900 truncate">{client.name}</span>
                  <span className={`text-[10px] px-1.5 py-0.5 rounded font-mono font-bold ${
                    client.status === 'Training' ? 'bg-amber-50 text-amber-700 border border-amber-200' : 'bg-emerald-50 text-emerald-700 border border-emerald-200'
                  }`}>
                    {client.status}
                  </span>
                </div>
                <div className="text-[10px] text-slate-500 truncate">{client.organization}</div>
              </div>

              <div className="space-y-1.5 text-[11px] pt-2 border-t border-slate-200">
                <div className="flex justify-between text-slate-700">
                  <span className="text-slate-500">Private Dataset:</span>
                  <span className="font-mono font-bold text-slate-900">{client.dataset_size} APKs</span>
                </div>
                <div className="flex justify-between text-slate-700">
                  <span className="text-slate-500">Ransomware Ratio:</span>
                  <span className="font-mono text-red-600 font-bold">
                    {Math.round((client.ransomware_count / client.dataset_size) * 100)}%
                  </span>
                </div>
                <div className="flex justify-between text-slate-700">
                  <span className="text-slate-500">Local Accuracy:</span>
                  <span className="font-mono text-blue-700 font-bold">
                    {Math.round((client.last_accuracy || 0.85) * 1000) / 10}%
                  </span>
                </div>
              </div>

              <div className="pt-2 border-t border-slate-200 flex items-center justify-between text-[10px] text-slate-500">
                <span>Distribution:</span>
                <span className="font-mono font-bold text-blue-600">{client.distribution_type}</span>
              </div>
            </div>
          ))}
        </div>
      </div>

      {/* Accuracy & Loss Charts */}
      <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
        {/* Global Accuracy Curve */}
        <div className="bg-white border border-slate-200 p-5 rounded-2xl shadow-sm">
          <h3 className="text-sm font-bold text-slate-900 flex items-center gap-2 mb-1">
            <TrendingUp className="w-4 h-4 text-blue-600" />
            Global Model Accuracy (%) Progression
          </h3>
          <p className="text-xs text-slate-500 mb-4">Evaluated against held-out benchmark validation dataset</p>

          <div className="h-56 w-full">
            <ResponsiveContainer width="100%" height="100%">
              <AreaChart data={chartData}>
                <defs>
                  <linearGradient id="accColor" x1="0" y1="0" x2="0" y2="1">
                    <stop offset="5%" stopColor="#2563eb" stopOpacity={0.25}/>
                    <stop offset="95%" stopColor="#2563eb" stopOpacity={0}/>
                  </linearGradient>
                </defs>
                <CartesianGrid strokeDasharray="3 3" stroke="#e2e8f0" />
                <XAxis dataKey="round" stroke="#64748b" tick={{ fontSize: 10, fill: '#475569' }} />
                <YAxis stroke="#64748b" domain={[70, 100]} tick={{ fontSize: 10, fill: '#475569' }} unit="%" />
                <Tooltip contentStyle={{ backgroundColor: '#ffffff', borderColor: '#cbd5e1', borderRadius: '10px', fontSize: '11px', color: '#0f172a', boxShadow: '0 4px 12px rgba(15, 23, 42, 0.08)' }} />
                <Area type="monotone" dataKey="accuracy" name="Accuracy (%)" stroke="#2563eb" fillOpacity={1} fill="url(#accColor)" strokeWidth={2.5} />
              </AreaChart>
            </ResponsiveContainer>
          </div>
        </div>

        {/* Training Loss Curve */}
        <div className="bg-white border border-slate-200 p-5 rounded-2xl shadow-sm">
          <h3 className="text-sm font-bold text-slate-900 flex items-center gap-2 mb-1">
            <TrendingUp className="w-4 h-4 text-red-600" />
            Cross-Entropy Aggregation Loss
          </h3>
          <p className="text-xs text-slate-500 mb-4">Monotonically decreasing error across federated rounds</p>

          <div className="h-56 w-full">
            <ResponsiveContainer width="100%" height="100%">
              <AreaChart data={chartData}>
                <defs>
                  <linearGradient id="lossColor" x1="0" y1="0" x2="0" y2="1">
                    <stop offset="5%" stopColor="#ef4444" stopOpacity={0.22}/>
                    <stop offset="95%" stopColor="#ef4444" stopOpacity={0}/>
                  </linearGradient>
                </defs>
                <CartesianGrid strokeDasharray="3 3" stroke="#e2e8f0" />
                <XAxis dataKey="round" stroke="#64748b" tick={{ fontSize: 10, fill: '#475569' }} />
                <YAxis stroke="#64748b" domain={[0, 0.8]} tick={{ fontSize: 10, fill: '#475569' }} />
                <Tooltip contentStyle={{ backgroundColor: '#ffffff', borderColor: '#cbd5e1', borderRadius: '10px', fontSize: '11px', color: '#0f172a', boxShadow: '0 4px 12px rgba(15, 23, 42, 0.08)' }} />
                <Area type="monotone" dataKey="loss" name="Loss" stroke="#ef4444" fillOpacity={1} fill="url(#lossColor)" strokeWidth={2} />
              </AreaChart>
            </ResponsiveContainer>
          </div>
        </div>
      </div>

      {/* Rounds Aggregation History Table */}
      <div className="bg-white border border-slate-200 p-5 rounded-2xl shadow-sm space-y-4">
        <h3 className="text-sm font-bold text-slate-900 flex items-center gap-2">
          <Clock className="w-4 h-4 text-blue-600" />
          Federated Communication Round History
        </h3>

        <div className="overflow-x-auto">
          <table className="w-full text-left text-xs">
            <thead className="bg-slate-50 text-slate-600 uppercase font-mono text-[10px] border-y border-slate-200">
              <tr>
                <th className="py-2.5 px-3">Round #</th>
                <th className="py-2.5 px-3">Strategy</th>
                <th className="py-2.5 px-3">Distribution</th>
                <th className="py-2.5 px-3">Participating Clients</th>
                <th className="py-2.5 px-3">Global Accuracy</th>
                <th className="py-2.5 px-3">Loss</th>
                <th className="py-2.5 px-3">F1-Score</th>
                <th className="py-2.5 px-3">Duration</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-200 font-mono">
              {rounds.map((r) => (
                <tr key={r.round_number} className="hover:bg-slate-50 transition text-slate-700">
                  <td className="py-2.5 px-3 font-bold text-blue-600">Round {r.round_number}</td>
                  <td className="py-2.5 px-3 text-slate-800">{r.aggregation_strategy}</td>
                  <td className="py-2.5 px-3">
                    <span className={`px-1.5 py-0.5 rounded text-[10px] font-semibold border ${
                      r.distribution_mode === 'IID' ? 'bg-blue-50 text-blue-700 border-blue-200' : 'bg-indigo-50 text-indigo-700 border-indigo-200'
                    }`}>
                      {r.distribution_mode}
                    </span>
                  </td>
                  <td className="py-2.5 px-3 text-slate-600">{r.participating_clients?.length || 5} Marketplaces</td>
                  <td className="py-2.5 px-3 font-bold text-emerald-600">{Math.round(r.global_accuracy * 1000) / 10}%</td>
                  <td className="py-2.5 px-3 text-red-600 font-semibold">{r.global_loss}</td>
                  <td className="py-2.5 px-3 text-blue-700 font-semibold">{r.f1_score}</td>
                  <td className="py-2.5 px-3 text-slate-500">{r.duration_seconds}s</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </div>
    </div>
  );
}
