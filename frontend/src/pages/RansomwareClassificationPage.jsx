import React, { useState, useEffect } from 'react';
import {
  ShieldAlert,
  ShieldCheck,
  AlertTriangle,
  Cpu,
  Clock,
  Layers,
  FileCheck,
  Download,
  Share2,
  ExternalLink,
  Lock,
  Flame,
  CheckCircle2
} from 'lucide-react';
import { getApkHistory, getApkResult, getReportDownloadUrl } from '../services/api';

export default function RansomwareClassificationPage({ selectedApk }) {
  const [apks, setApks] = useState([]);
  const [currentId, setCurrentId] = useState(selectedApk?.apk_id || null);
  const [apkResult, setApkResult] = useState(null);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState(null);

  useEffect(() => {
    if (selectedApk?.apk_id) {
      setCurrentId(selectedApk.apk_id);
    }
  }, [selectedApk?.apk_id]);

  useEffect(() => {
    getApkHistory()
      .then((history) => {
        const list = Array.isArray(history) ? history : [];
        setApks(list);
        if (!currentId) {
          const analyzed = list.find((a) => a.status === 'analyzed') || list[0];
          if (analyzed) setCurrentId(analyzed.id);
        }
      })
      .catch((err) => setError(err.message || 'Unable to load APK history.'));
  }, []);

  useEffect(() => {
    if (currentId) {
      setLoading(true);
      setError(null);
      getApkResult(currentId)
        .then(setApkResult)
        .catch((err) => {
          setApkResult(null);
          setError(err.message || 'No classification result available for this APK yet.');
        })
        .finally(() => setLoading(false));
    }
  }, [currentId]);

  const classification = apkResult?.classification || 'Unknown';
  const confidence = apkResult?.confidence ?? 0;
  const riskScore = apkResult?.risk_score ?? 0;

  const getVerdictTheme = () => {
    if (classification === 'Ransomware') {
      return {
        bg: 'bg-red-50/70',
        border: 'border-red-200',
        badgeBg: 'bg-red-100',
        badgeText: 'text-red-800',
        textColor: 'text-red-600',
        riskLevel: 'CRITICAL',
        riskColor: 'text-red-600',
        icon: ShieldAlert
      };
    }
    if (classification === 'Other Malware') {
      return {
        bg: 'bg-amber-50/70',
        border: 'border-amber-200',
        badgeBg: 'bg-amber-100',
        badgeText: 'text-amber-800',
        textColor: 'text-amber-600',
        riskLevel: 'HIGH',
        riskColor: 'text-amber-600',
        icon: AlertTriangle
      };
    }
    if (classification === 'Suspicious') {
      return {
        bg: 'bg-indigo-50/70',
        border: 'border-indigo-200',
        badgeBg: 'bg-indigo-100',
        badgeText: 'text-indigo-800',
        textColor: 'text-indigo-600',
        riskLevel: 'MODERATE',
        riskColor: 'text-indigo-600',
        icon: AlertTriangle
      };
    }
    return {
      bg: 'bg-emerald-50/70',
      border: 'border-emerald-200',
      badgeBg: 'bg-emerald-100',
      badgeText: 'text-emerald-800',
      textColor: 'text-emerald-600',
      riskLevel: 'SAFE / LOW',
      riskColor: 'text-emerald-600',
      icon: ShieldCheck
    };
  };

  const theme = getVerdictTheme();
  const Icon = theme.icon;

  return (
    <div className="space-y-6">
      {/* Page Header */}
      <div className="flex flex-col md:flex-row md:items-center justify-between gap-4">
        <div>
          <h2 className="text-xl font-extrabold text-slate-900 flex items-center gap-2">
            <Cpu className="w-5 h-5 text-blue-600" />
            Ransomware Behavior Classification Verdict
          </h2>
          <p className="text-xs text-slate-600 mt-1">
            Authoritative multi-class categorization derived from the Federated Averaged Global Detection Model.
          </p>
        </div>

        {apks.length > 0 && (
          <div className="flex items-center space-x-2">
            <span className="text-xs text-slate-600 font-medium">Target Sample:</span>
            <select
              value={currentId || ''}
              onChange={(e) => setCurrentId(Number(e.target.value))}
              className="bg-white border border-slate-300 text-xs text-slate-800 rounded-lg px-3 py-1.5 focus:outline-none focus:border-blue-600 focus:ring-2 focus:ring-blue-500/20 font-mono shadow-xs"
            >
              {apks.map((a) => (
                <option key={a.id} value={a.id}>
                  {a.filename} ({a.status})
                </option>
              ))}
            </select>
          </div>
        )}
      </div>

      {error && (
        <div className="p-3 bg-amber-50 border border-amber-200 rounded-xl text-xs text-amber-800">
          {error}
        </div>
      )}

      {!apkResult ? (
        <div className="bg-white border border-slate-200 p-10 rounded-2xl shadow-sm text-center text-xs text-slate-500">
          {loading
            ? 'Loading classification verdict from backend...'
            : 'No analyzed APK classification selected. Upload and analyze an APK in Android APK Analysis or choose an analyzed sample above.'}
        </div>
      ) : (
        /* Main Classification Card */
        <div className={`p-6 rounded-2xl border ${theme.bg} ${theme.border} space-y-6 shadow-sm`}>
          <div className="flex flex-col md:flex-row md:items-center justify-between gap-4 border-b border-slate-200 pb-6">
            <div className="flex items-start space-x-4">
              <div className={`p-3.5 rounded-2xl ${theme.badgeBg} ${theme.textColor} shadow-xs shrink-0`}>
                <Icon className="w-9 h-9" />
              </div>

              <div>
                <div className="flex items-center space-x-2">
                  <span className="text-xs uppercase font-mono tracking-wider text-slate-500">Federated Classification</span>
                  <span className={`px-2 py-0.5 rounded text-[10px] font-mono font-bold ${theme.badgeBg} ${theme.badgeText}`}>
                    {theme.riskLevel} RISK
                  </span>
                </div>
                <h1 className="text-3xl font-black text-slate-900 mt-1 flex items-center gap-3 flex-wrap">
                  <span>{classification.toUpperCase()}</span>
                  <span className="text-sm font-medium text-slate-600 font-mono">
                    ({Math.round(confidence * 1000) / 10}% Model Confidence)
                  </span>
                </h1>
                <div className="text-xs text-slate-500 mt-1 font-mono">
                  Target App: <span className="text-slate-800 font-semibold">{apkResult.package_name || 'N/A'}</span>
                </div>
              </div>
            </div>

            <div className="flex items-center space-x-6 shrink-0">
              <div className="text-right">
                <div className="text-[11px] text-slate-500 uppercase font-mono">Risk Level Index</div>
                <div className={`text-4xl font-black font-mono ${theme.riskColor}`}>
                  {riskScore} <span className="text-xs text-slate-400">/ 100</span>
                </div>
              </div>

              {apkResult.id && (
                <a
                  href={getReportDownloadUrl(apkResult.id)}
                  target="_blank"
                  rel="noreferrer"
                  className="px-4 py-2.5 bg-blue-600 hover:bg-blue-700 text-white rounded-xl text-xs font-semibold flex items-center space-x-2 shadow-sm shadow-blue-600/20 transition"
                >
                  <Download className="w-4 h-4" />
                  <span>Download Report</span>
                </a>
              )}
            </div>
          </div>

          {/* Detailed Application & Model Provenance */}
          <div className="grid grid-cols-2 md:grid-cols-4 gap-4 text-xs">
            <div className="bg-white p-3.5 rounded-xl border border-slate-200 shadow-xs">
              <div className="text-slate-500 font-medium">Model Provenance</div>
              <div className="font-mono text-blue-700 font-bold mt-1 truncate">
                {apkResult.model_version}
              </div>
              <div className="text-[10px] text-slate-500 mt-0.5">FedAvg Aggregation</div>
            </div>

            <div className="bg-white p-3.5 rounded-xl border border-slate-200 shadow-xs">
              <div className="text-slate-500 font-medium">Cryptographic SHA-256</div>
              <div className="font-mono text-slate-800 font-bold mt-1 truncate text-[11px]" title={apkResult.sha256 || ''}>
                {apkResult.sha256 || 'N/A'}
              </div>
              <div className="text-[10px] text-slate-500 mt-0.5">Verified Package Hash</div>
            </div>

            <div className="bg-white p-3.5 rounded-xl border border-slate-200 shadow-xs">
              <div className="text-slate-500 font-medium">Analysis Methodology</div>
              <div className="font-mono text-slate-900 font-bold mt-1">
                {apkResult.analysis_type || 'Static + Dynamic Telemetry'}
              </div>
              <div className="text-[10px] text-slate-500 mt-0.5">Multi-source Fusion</div>
            </div>

            <div className="bg-white p-3.5 rounded-xl border border-slate-200 shadow-xs">
              <div className="text-slate-500 font-medium">Analysis Timestamp</div>
              <div className="font-mono text-slate-800 font-bold mt-1">
                {apkResult.created_at ? new Date(apkResult.created_at).toLocaleString() : 'N/A'}
              </div>
              <div className="text-[10px] text-slate-500 mt-0.5">Recorded in SQLite Audit</div>
            </div>
          </div>

          {/* Corroborating Forensic Evidence */}
          <div className="space-y-3">
            <div className="text-xs font-bold text-slate-900 uppercase tracking-wider flex items-center gap-2">
              <Flame className="w-4 h-4 text-red-600" />
              Detection Evidence &amp; Suspicious Activities
            </div>

            {apkResult.suspicious_indicators?.length > 0 ? (
              <div className="grid grid-cols-1 md:grid-cols-2 gap-3">
                {apkResult.suspicious_indicators.map((evidence, i) => (
                  <div key={i} className="p-3 bg-white border border-slate-200 rounded-xl flex items-start space-x-2.5 text-xs text-slate-700 shadow-xs">
                    <CheckCircle2 className="w-4 h-4 text-red-600 shrink-0 mt-0.5" />
                    <span>{evidence}</span>
                  </div>
                ))}
              </div>
            ) : (
              <div className="p-3 bg-white border border-slate-200 rounded-xl text-xs text-slate-600">
                No suspicious indicators flagged for this application.
              </div>
            )}
          </div>
        </div>
      )}
    </div>
  );
}
