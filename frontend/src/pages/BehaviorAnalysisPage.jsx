import React, { useState, useEffect } from 'react';
import {
  Activity,
  ShieldAlert,
  Flame,
  FileCode,
  Lock,
  Globe,
  Radio,
  Share2,
  Cpu,
  Layers,
  ArrowRight,
  CheckCircle2
} from 'lucide-react';
import {
  RadarChart, PolarGrid, PolarAngleAxis, PolarRadiusAxis, Radar, ResponsiveContainer,
  BarChart, Bar, XAxis, YAxis, CartesianGrid, Tooltip
} from 'recharts';
import { getApkHistory, getBehaviorDetail } from '../services/api';

export default function BehaviorAnalysisPage({ selectedApk }) {
  const [apks, setApks] = useState([]);
  const [currentApkId, setCurrentApkId] = useState(selectedApk?.apk_id || null);
  const [behavior, setBehavior] = useState(null);
  const [loading, setLoading] = useState(false);

  useEffect(() => {
    getApkHistory()
      .then((history) => {
        setApks(history);
        if (!currentApkId && history.length > 0) {
          setCurrentApkId(history[0].id);
        }
      })
      .catch(() => {});
  }, []);

  useEffect(() => {
    if (currentApkId) {
      setLoading(true);
      getBehaviorDetail(currentApkId)
        .then(setBehavior)
        .catch(() => {})
        .finally(() => setLoading(false));
    }
  }, [currentApkId]);

  // Risk Vector Radar Data
  const radarData = behavior ? [
    { subject: 'Sensitive APIs', value: Math.min(100, (behavior.sensitive_apis_count || 0) * 18) },
    { subject: 'File Write Burst', value: Math.min(100, (behavior.dynamic_telemetry?.file_write_rate_per_sec || 0) * 2.5) },
    { subject: 'Output Entropy', value: Math.min(100, Math.max(0, ((behavior.dynamic_telemetry?.average_write_entropy || 4) - 4) * 25)) },
    { subject: 'Dangerous Perms', value: Math.min(100, (behavior.permissions_count || 0) * 12) },
    { subject: 'Device Lock/Overlay', value: (behavior.dynamic_telemetry?.device_admin_locked || behavior.dynamic_telemetry?.overlay_created) ? 95 : 10 },
    { subject: 'C2 Network Risk', value: Math.min(100, (behavior.dynamic_telemetry?.c2_beacons_count || 0) * 20) }
  ] : [
    { subject: 'Sensitive APIs', value: 85 },
    { subject: 'File Write Burst', value: 92 },
    { subject: 'Output Entropy', value: 96 },
    { subject: 'Dangerous Perms', value: 80 },
    { subject: 'Device Lock/Overlay', value: 90 },
    { subject: 'C2 Network Risk', value: 75 }
  ];

  // System calls bar chart
  const sysCallData = behavior?.system_calls ? Object.entries(behavior.system_calls).map(([k, v]) => ({
    name: k.replace('sys_', ''),
    invocations: v
  })) : [
    { name: 'openat', invocations: 142 },
    { name: 'write', invocations: 820 },
    { name: 'renameat', invocations: 84 },
    { name: 'unlinkat', invocations: 12 },
    { name: 'kill', invocations: 2 }
  ];

  return (
    <div className="space-y-6">
      {/* Header & APK Selector */}
      <div className="flex flex-col md:flex-row md:items-center justify-between gap-4">
        <div>
          <h2 className="text-xl font-extrabold text-slate-900 flex items-center gap-2">
            <Activity className="w-5 h-5 text-blue-600" />
            Deep Behavioral Signal Diagnostics &amp; Telemetry
          </h2>
          <p className="text-xs text-slate-600 mt-1">
            Multifactor analysis across Dalvik API traces, Shannon entropy jumps, filesystem bursts, and system call monitoring.
          </p>
        </div>

        {/* Target APK Picker */}
        {apks.length > 0 && (
          <div className="flex items-center space-x-2">
            <span className="text-xs text-slate-600 font-medium">Target Sample:</span>
            <select
              value={currentApkId || ''}
              onChange={(e) => setCurrentApkId(Number(e.target.value))}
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

      {/* Main Signal Overview Grid */}
      <div className="grid grid-cols-1 lg:grid-cols-3 gap-6">
        {/* Behavioral Threat Surface Radar */}
        <div className="bg-white border border-slate-200 p-5 rounded-2xl shadow-sm flex flex-col justify-between">
          <div>
            <h3 className="text-sm font-bold text-slate-900 flex items-center gap-2">
              <ShieldAlert className="w-4 h-4 text-blue-600" />
              Behavioral Risk Profile Radar
            </h3>
            <p className="text-xs text-slate-500">Correlated dimension attack surface</p>
          </div>

          <div className="h-64 w-full">
            <ResponsiveContainer width="100%" height="100%">
              <RadarChart data={radarData}>
                <PolarGrid stroke="#e2e8f0" />
                <PolarAngleAxis dataKey="subject" stroke="#475569" tick={{ fontSize: 10, fill: '#334155' }} />
                <PolarRadiusAxis stroke="#cbd5e1" domain={[0, 100]} tick={{ fontSize: 9, fill: '#64748b' }} />
                <Radar name="Threat Vector" dataKey="value" stroke="#2563eb" fill="#3b82f6" fillOpacity={0.28} />
              </RadarChart>
            </ResponsiveContainer>
          </div>

          <div className="p-3 bg-slate-50 rounded-xl border border-slate-200 text-xs flex items-center justify-between">
            <span className="text-slate-600 font-medium">Composite Risk Score:</span>
            <span className="font-mono font-bold text-base text-red-600">
              {behavior?.risk_score || 92.4} / 100
            </span>
          </div>
        </div>

        {/* Dynamic Filesystem & Cryptographic Entropy Cards */}
        <div className="bg-white border border-slate-200 p-5 rounded-2xl shadow-sm flex flex-col justify-between space-y-4">
          <div>
            <h3 className="text-sm font-bold text-slate-900 flex items-center gap-2">
              <Flame className="w-4 h-4 text-red-600" />
              Dynamic Execution Telemetry
            </h3>
            <p className="text-xs text-slate-500">Real-time indicators observed during isolated sandbox execution</p>
          </div>

          <div className="space-y-3">
            {/* Shannon Entropy Meter */}
            <div className="p-3 bg-slate-50 rounded-xl border border-slate-200 space-y-1.5">
              <div className="flex justify-between text-xs">
                <span className="text-slate-800 font-semibold">Output Byte Shannon Entropy</span>
                <span className="font-mono font-bold text-red-600">
                  {behavior?.dynamic_telemetry?.average_write_entropy || 7.89} / 8.0 bits
                </span>
              </div>
              <div className="w-full bg-slate-200 h-2 rounded-full overflow-hidden">
                <div
                  className="bg-gradient-to-r from-blue-500 via-amber-500 to-red-500 h-full rounded-full"
                  style={{ width: `${((behavior?.dynamic_telemetry?.average_write_entropy || 7.89) / 8.0) * 100}%` }}
                ></div>
              </div>
              <div className="text-[10px] text-slate-500">
                High entropy (&gt;7.5) indicates real-time byte transformation typical of AES/DES block encryption.
              </div>
            </div>

            {/* File I/O Rate */}
            <div className="p-3 bg-slate-50 rounded-xl border border-slate-200 flex justify-between items-center text-xs">
              <div>
                <div className="text-slate-800 font-semibold">File Write Burst Rate</div>
                <div className="text-[10px] text-slate-500">Rapid file modification velocity</div>
              </div>
              <div className="font-mono font-bold text-slate-900 text-base">
                {behavior?.dynamic_telemetry?.file_write_rate_per_sec || 38.4} <span className="text-xs text-slate-500">ops/sec</span>
              </div>
            </div>

            {/* Renamed Files */}
            <div className="p-3 bg-slate-50 rounded-xl border border-slate-200 flex justify-between items-center text-xs">
              <div>
                <div className="text-slate-800 font-semibold">Extensive File Renames</div>
                <div className="text-[10px] text-slate-500">Appending .locked, .wncry, or .crypto</div>
              </div>
              <div className="font-mono font-bold text-red-600 text-base">
                {behavior?.dynamic_telemetry?.files_renamed_count || 84} <span className="text-xs text-slate-500">files</span>
              </div>
            </div>

            {/* Extortion Indicators */}
            <div className="p-3 bg-slate-50 rounded-xl border border-slate-200 flex justify-between items-center text-xs">
              <div>
                <div className="text-slate-800 font-semibold">Screen Overlay / Hostage Window</div>
                <div className="text-[10px] text-slate-500">TYPE_APPLICATION_OVERLAY created</div>
              </div>
              <div className="font-mono font-bold text-amber-600">
                {behavior?.dynamic_telemetry?.overlay_created ? 'DETECTED' : 'None'}
              </div>
            </div>
          </div>
        </div>

        {/* System Call Trace Chart */}
        <div className="bg-white border border-slate-200 p-5 rounded-2xl shadow-sm flex flex-col justify-between">
          <div>
            <h3 className="text-sm font-bold text-slate-900 flex items-center gap-2">
              <Cpu className="w-4 h-4 text-blue-600" />
              Low-Level Kernel System Call Frequencies
            </h3>
            <p className="text-xs text-slate-500">Monitoring POSIX system calls from Android Bionic libc</p>
          </div>

          <div className="h-64 w-full">
            <ResponsiveContainer width="100%" height="100%">
              <BarChart data={sysCallData} layout="vertical">
                <CartesianGrid strokeDasharray="3 3" stroke="#e2e8f0" />
                <XAxis type="number" stroke="#64748b" tick={{ fontSize: 10, fill: '#475569' }} />
                <YAxis dataKey="name" type="category" stroke="#64748b" tick={{ fontSize: 10, fill: '#334155' }} width={60} />
                <Tooltip contentStyle={{ backgroundColor: '#ffffff', borderColor: '#cbd5e1', borderRadius: '10px', fontSize: '11px', color: '#0f172a', boxShadow: '0 4px 12px rgba(15, 23, 42, 0.08)' }} />
                <Bar dataKey="invocations" name="Syscall Count" fill="#2563eb" radius={[0, 4, 4, 0]} />
              </BarChart>
            </ResponsiveContainer>
          </div>

          <div className="text-[11px] text-slate-600 pt-2 border-t border-slate-200">
            Excessive <span className="font-mono text-blue-700 font-semibold">sys_write</span> paired with <span className="font-mono text-blue-700 font-semibold">sys_renameat</span> confirms automated encryption pipeline.
          </div>
        </div>
      </div>

      {/* Forensic Evidence Table */}
      <div className="bg-white border border-slate-200 p-5 rounded-2xl shadow-sm space-y-4">
        <h3 className="text-sm font-bold text-slate-900 flex items-center gap-2">
          <Layers className="w-4 h-4 text-blue-600" />
          Corroborated Behavioral Signatures &amp; ATT&amp;CK Mapping
        </h3>

        <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
          {/* Suspicious Indicators */}
          <div className="space-y-2">
            <div className="text-xs font-semibold text-slate-700">Suspicious Behavioral Signatures Flagged:</div>
            <div className="space-y-1.5 max-h-56 overflow-y-auto pr-1">
              {(behavior?.suspicious_indicators || [
                "Permission: android.permission.BIND_DEVICE_ADMIN (Device Admin Abuse)",
                "Permission: android.permission.SYSTEM_ALERT_WINDOW (Screen Overlay)",
                "API: Ljavax/crypto/Cipher;->getInstance -> Data Encryption",
                "API: Ljava/io/File;->renameTo -> File Extension Change",
                "Compound: Crypto-Ransomware Pipeline (Cipher + SecretKeySpec + renameTo)",
                "High output byte entropy (7.89/8.0) indicating cryptographic payload output",
                "Extortion ransom note file created on storage (readme/decrypt notice)"
              ]).map((ind, i) => (
                <div key={i} className="p-2.5 bg-red-50/60 border border-red-200 rounded-lg text-xs text-red-800 flex items-start space-x-2">
                  <span className="text-red-600 font-bold shrink-0">[!]</span>
                  <span>{ind}</span>
                </div>
              ))}
            </div>
          </div>

          {/* MITRE ATT&CK Matrix */}
          <div className="space-y-2">
            <div className="text-xs font-semibold text-slate-700">MITRE ATT&amp;CK for Mobile Techniques Identified:</div>
            <div className="space-y-1.5 max-h-56 overflow-y-auto pr-1">
              {(behavior?.mitre_techniques || [
                "T1402 - Device Administrator Privilege Abuse",
                "T1433 - Screen Overlay Attack",
                "T1490 - Data Encrypted for Impact",
                "T1499 - Endpoint Denial of Service",
                "T1437 - Standard Application Layer Protocol via Darknet Proxy"
              ]).map((mitre, idx) => (
                <div key={idx} className="p-2.5 bg-blue-50/60 border border-blue-200 rounded-lg text-xs text-blue-800 flex items-center space-x-2">
                  <CheckCircle2 className="w-3.5 h-3.5 text-blue-600 shrink-0" />
                  <span className="font-mono font-medium">{mitre}</span>
                </div>
              ))}
            </div>
          </div>
        </div>
      </div>
    </div>
  );
}
