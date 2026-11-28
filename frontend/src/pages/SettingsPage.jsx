import React, { useState, useEffect } from 'react';
import {
  Settings,
  Database,
  Radio,
  Sliders,
  User,
  Shield,
  CheckCircle2,
  Server,
  Layers,
  Cpu
} from 'lucide-react';
import { getSystemHealth, getCurrentUser } from '../services/api';

export default function SettingsPage() {
  const [health, setHealth] = useState(null);
  const user = getCurrentUser();

  useEffect(() => {
    getSystemHealth()
      .then(setHealth)
      .catch(() => setHealth({ status: 'offline', database_connected: false, participating_marketplaces: 0 }));
  }, []);

  return (
    <div className="space-y-6">
      {/* Header */}
      <div>
        <h2 className="text-xl font-extrabold text-slate-900 flex items-center gap-2">
          <Settings className="w-5 h-5 text-blue-600" />
          System Configuration &amp; Node Settings
        </h2>
        <p className="text-xs text-slate-600 mt-1">
          Manage federated aggregation hyperparameters, marketplace client topology, database status, and analyst profiles.
        </p>
      </div>

      <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
        {/* Analyst Profile */}
        <div className="bg-white border border-slate-200 p-5 rounded-2xl shadow-sm space-y-4">
          <h3 className="text-sm font-bold text-slate-900 flex items-center gap-2 border-b border-slate-200 pb-3">
            <User className="w-4 h-4 text-blue-600" />
            Security Operator Profile
          </h3>

          <div className="space-y-3 text-xs">
            <div className="flex justify-between py-2 border-b border-slate-200 text-slate-700">
              <span className="text-slate-500">Authenticated Username:</span>
              <span className="font-mono font-bold text-slate-900">{user?.username || 'Not signed in'}</span>
            </div>
            <div className="flex justify-between py-2 border-b border-slate-200 text-slate-700">
              <span className="text-slate-500">Security Clearance / Role:</span>
              <span className="font-mono font-semibold text-blue-700">{user?.role || '—'}</span>
            </div>
            <div className="flex justify-between py-2 border-b border-slate-200 text-slate-700">
              <span className="text-slate-500">Assigned Organization:</span>
              <span className="text-slate-800 font-medium">{user?.organization || '—'}</span>
            </div>
            <div className="flex justify-between py-2 text-slate-700">
              <span className="text-slate-500">Session Status:</span>
              <span className={`font-bold ${user ? 'text-emerald-600' : 'text-amber-600'}`}>
                {user ? 'Authenticated Session Active' : 'Guest / Unauthenticated'}
              </span>
            </div>
          </div>
        </div>

        {/* System & Database Health */}
        <div className="bg-white border border-slate-200 p-5 rounded-2xl shadow-sm space-y-4">
          <h3 className="text-sm font-bold text-slate-900 flex items-center gap-2 border-b border-slate-200 pb-3">
            <Database className="w-4 h-4 text-emerald-600" />
            Database &amp; API Diagnostics
          </h3>

          <div className="space-y-3 text-xs">
            <div className="flex justify-between py-2 border-b border-slate-200 text-slate-700">
              <span className="text-slate-500">Backend API Status:</span>
              <span className={`font-bold flex items-center gap-1.5 ${health?.status === 'online' ? 'text-emerald-600' : (health?.status === 'offline' ? 'text-red-600' : 'text-amber-600')}`}>
                <span className={`w-2 h-2 rounded-full ${health?.status === 'online' ? 'bg-emerald-500 animate-pulse' : 'bg-red-500'}`}></span>
                {health?.status ? health.status.toUpperCase() : 'CHECKING...'}
              </span>
            </div>
            <div className="flex justify-between py-2 border-b border-slate-200 text-slate-700">
              <span className="text-slate-500">SQLAlchemy SQLite Engine:</span>
              <span className={`font-bold ${health?.database_connected ? 'text-emerald-600' : 'text-slate-500'}`}>
                {health ? (health.database_connected ? 'Connected' : 'Disconnected') : 'Checking...'}
              </span>
            </div>
            <div className="flex justify-between py-2 border-b border-slate-200 text-slate-700">
              <span className="text-slate-500">Participating Marketplaces:</span>
              <span className="font-mono font-bold text-slate-900">{health ? `${health.participating_marketplaces} Node Clients` : '—'}</span>
            </div>
            <div className="flex justify-between py-2 text-slate-700">
              <span className="text-slate-500">Active Global Model:</span>
              <span className="text-blue-700 font-mono font-bold">{health?.active_global_model || 'Unavailable'}</span>
            </div>
          </div>
        </div>
      </div>

      {/* Federated Learning Hyperparameters */}
      <div className="bg-white border border-slate-200 p-5 rounded-2xl shadow-sm space-y-4">
        <h3 className="text-sm font-bold text-slate-900 flex items-center gap-2 border-b border-slate-200 pb-3">
          <Sliders className="w-4 h-4 text-blue-600" />
          Default Federated Learning Hyperparameters
        </h3>

        <div className="grid grid-cols-1 md:grid-cols-3 gap-4 text-xs">
          <div className="p-3 bg-slate-50 rounded-xl border border-slate-200 space-y-1">
            <div className="text-slate-500 font-medium">Aggregation Algorithm</div>
            <div className="text-sm font-bold font-mono text-blue-700">Federated Averaging (FedAvg)</div>
            <div className="text-[10px] text-slate-500">Sample-weighted parameter aggregation</div>
          </div>

          <div className="p-3 bg-slate-50 rounded-xl border border-slate-200 space-y-1">
            <div className="text-slate-500 font-medium">Neural Network Topology</div>
            <div className="text-sm font-bold font-mono text-slate-900">35-In &rarr; 128 &rarr; 64 &rarr; 32 &rarr; 4-Out</div>
            <div className="text-[10px] text-slate-500">BatchNorm1d, ReLU, Dropout(0.2)</div>
          </div>

          <div className="p-3 bg-slate-50 rounded-xl border border-slate-200 space-y-1">
            <div className="text-slate-500 font-medium">Privacy Boundary Protocol</div>
            <div className="text-sm font-bold font-mono text-emerald-600">Zero Raw Dataset Transmissions</div>
            <div className="text-[10px] text-slate-500">Only parameter weights &amp; sanitized IOCs</div>
          </div>
        </div>
      </div>
    </div>
  );
}
