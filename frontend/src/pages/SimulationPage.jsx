/**
 * SimulationPage.jsx
 *
 * CyberLab Ransomware Simulation & Defense — integrated into the
 * React dashboard. All simulation work runs in the FastAPI backend
 * which wraps the Python CyberLab engine.
 */

import React, { useState, useEffect, useRef, useCallback } from 'react';
import {
  ShieldCheck, Zap, Eye, Key, Database, Network,
  RefreshCw, Play, Square, AlertTriangle, CheckCircle,
  Cpu, HardDrive, Activity, FileWarning, Lock,
  Bug, Radar, FileText, ChevronRight, Terminal, BarChart3
} from 'lucide-react';
import {
  getSimulationStatus, setupSandbox, createBackup, restoreBackup,
  launchAttack, decryptFiles, configureDefense, getDefenseEvents,
  getEntropyAnalysis, runForensicAnalysis, getMemoryDump,
  getKeyStatus, rotateKey, toggleNetwork, getNetworkTraffic,
  runPentestScan, exploitVuln, getSimTimeline
} from '../services/api';

/* ─────────────────────────── helpers ─────────────────────────── */
const Badge = ({ children, color = 'blue' }) => {
  const cls = {
    blue:   'bg-blue-50 text-blue-700 border-blue-200',
    red:    'bg-red-50 text-red-700 border-red-200',
    green:  'bg-emerald-50 text-emerald-700 border-emerald-200',
    amber:  'bg-amber-50 text-amber-700 border-amber-200',
    slate:  'bg-slate-100 text-slate-600 border-slate-200',
  }[color] || 'bg-slate-100 text-slate-600 border-slate-200';
  return (
    <span className={`inline-flex items-center px-2 py-0.5 rounded text-xs font-semibold border ${cls}`}>
      {children}
    </span>
  );
};

const Card = ({ title, icon: Icon, iconColor = 'text-blue-600', children, className = '' }) => (
  <div className={`bg-white rounded-xl border border-slate-200 shadow-sm ${className}`}>
    <div className="flex items-center gap-2 px-4 py-3 border-b border-slate-100">
      {Icon && <Icon className={`w-4 h-4 ${iconColor}`} />}
      <h3 className="text-sm font-semibold text-slate-800">{title}</h3>
    </div>
    <div className="p-4">{children}</div>
  </div>
);

const Btn = ({ onClick, disabled, children, variant = 'primary', size = 'sm', className = '' }) => {
  const base = 'inline-flex items-center gap-1.5 font-medium rounded-lg transition-all focus:outline-none disabled:opacity-50 disabled:cursor-not-allowed';
  const sz = size === 'sm' ? 'px-3 py-1.5 text-xs' : 'px-4 py-2 text-sm';
  const v = {
    primary: 'bg-blue-600 text-white hover:bg-blue-700 shadow-sm',
    danger:  'bg-red-600 text-white hover:bg-red-700 shadow-sm',
    success: 'bg-emerald-600 text-white hover:bg-emerald-700 shadow-sm',
    ghost:   'bg-slate-100 text-slate-700 hover:bg-slate-200 border border-slate-200',
    amber:   'bg-amber-500 text-white hover:bg-amber-600 shadow-sm',
  }[variant] || '';
  return (
    <button onClick={onClick} disabled={disabled} className={`${base} ${sz} ${v} ${className}`}>
      {children}
    </button>
  );
};

const ProgressBar = ({ value, color = 'blue' }) => {
  const cls = { blue: 'bg-blue-500', red: 'bg-red-500', green: 'bg-emerald-500', amber: 'bg-amber-400' }[color] || 'bg-blue-500';
  return (
    <div className="w-full bg-slate-100 rounded-full h-2">
      <div className={`${cls} h-2 rounded-full transition-all duration-300`} style={{ width: `${Math.min(value, 100)}%` }} />
    </div>
  );
};

/* ─────────────────────────── main component ─────────────────────────── */
export default function SimulationPage() {
  const [status, setStatus]           = useState(null);
  const [loading, setLoading]         = useState(true);
  const [busy, setBusy]               = useState(false);
  const [log, setLog]                 = useState([]);
  const [activeTab, setActiveTab]     = useState('simulation');
  const [attackMode, setAttackMode]   = useState('standard');
  const [fileCount, setFileCount]     = useState(10);
  const [entropyData, setEntropyData] = useState(null);
  const [forensicReport, setForensicReport] = useState(null);
  const [memDump, setMemDump]         = useState(null);
  const [keyInfo, setKeyInfo]         = useState(null);
  const [networkEvents, setNetworkEvents] = useState([]);
  const [pentestResults, setPentestResults] = useState(null);
  const [timeline, setTimeline]       = useState([]);
  const logRef = useRef(null);

  const addLog = useCallback((msg, type = 'info') => {
    setLog(prev => [...prev.slice(-49), { msg, type, ts: new Date().toLocaleTimeString() }]);
  }, []);

  const refreshStatus = useCallback(async () => {
    try {
      const s = await getSimulationStatus();
      setStatus(s);
    } catch (e) {
      addLog(`Status fetch failed: ${e.message}`, 'error');
    }
  }, [addLog]);

  useEffect(() => {
    setLoading(true);
    refreshStatus().finally(() => setLoading(false));
    const iv = setInterval(refreshStatus, 5000);
    return () => clearInterval(iv);
  }, [refreshStatus]);

  // Auto-scroll log
  useEffect(() => {
    if (logRef.current) logRef.current.scrollTop = logRef.current.scrollHeight;
  }, [log]);

  /* ───── actions ───── */
  const act = async (fn, successMsg) => {
    setBusy(true);
    try {
      const r = await fn();
      addLog(successMsg || r?.message || 'Done', 'success');
      await refreshStatus();
      return r;
    } catch (e) {
      addLog(`Error: ${e.message}`, 'error');
    } finally {
      setBusy(false);
    }
  };

  const handleSetup = () => act(() => setupSandbox(fileCount), `Sandbox ready with ${fileCount} files`);
  const handleBackup = () => act(() => createBackup(), 'Backup snapshot created');
  const handleRestore = () => act(() => restoreBackup(), 'Sandbox restored from snapshot');
  const handleLaunch = () => act(() => launchAttack(attackMode, fileCount), `🔴 ${attackMode.toUpperCase()} attack complete`);
  const handleDecrypt = () => act(() => decryptFiles(), '🟢 Files decrypted successfully');
  const handleKeyRotate = () => act(() => rotateKey(), 'Encryption key rotated');
  const handleToggleNetwork = () => act(() => toggleNetwork(), 'Network simulation toggled');

  const handleEntropyAnalysis = async () => {
    setBusy(true);
    try {
      const r = await getEntropyAnalysis();
      setEntropyData(r);
      addLog(`Entropy analysed: ${r.files?.length} files, avg ${r.average_entropy}`, 'info');
    } catch (e) { addLog(`Error: ${e.message}`, 'error'); }
    finally { setBusy(false); }
  };

  const handleForensics = async () => {
    setBusy(true);
    try {
      const r = await runForensicAnalysis();
      setForensicReport(r);
      addLog(`Forensic analysis complete: ${r.compromised?.length} files diffed`, 'info');
    } catch (e) { addLog(`Error: ${e.message}`, 'error'); }
    finally { setBusy(false); }
  };

  const handleMemDump = async () => {
    setBusy(true);
    try {
      const r = await getMemoryDump();
      setMemDump(r);
      addLog(`Memory dump captured: ID ${r.dump_id}`, 'info');
    } catch (e) { addLog(`Error: ${e.message}`, 'error'); }
    finally { setBusy(false); }
  };

  const handleKeyStatus = async () => {
    setBusy(true);
    try {
      const r = await getKeyStatus();
      setKeyInfo(r);
      addLog(`Key status: ${r.status}`, 'info');
    } catch (e) { addLog(`Error: ${e.message}`, 'error'); }
    finally { setBusy(false); }
  };

  const handleNetworkRefresh = async () => {
    setBusy(true);
    try {
      const r = await getNetworkTraffic();
      if (r.events?.length) setNetworkEvents(prev => [...r.events, ...prev].slice(0, 30));
      addLog(`Network tick: ${r.events?.length} events`, 'info');
    } catch (e) { addLog(`Error: ${e.message}`, 'error'); }
    finally { setBusy(false); }
  };

  const handlePentest = async () => {
    setBusy(true);
    try {
      const r = await runPentestScan();
      setPentestResults(r);
      addLog(`Pen-test scan: ${r.findings?.length} findings, score ${r.threat_score}`, 'info');
    } catch (e) { addLog(`Error: ${e.message}`, 'error'); }
    finally { setBusy(false); }
  };

  const handleExploit = async (vid) => {
    setBusy(true);
    try {
      const r = await exploitVuln(vid);
      addLog(`Exploit ${vid}: ${r.success ? '✅ SUCCESS' : '❌ BLOCKED'} — ${r.message}`, r.success ? 'error' : 'success');
    } catch (e) { addLog(`Error: ${e.message}`, 'error'); }
    finally { setBusy(false); }
  };

  const handleTimeline = async () => {
    setBusy(true);
    try {
      const r = await getSimTimeline();
      setTimeline(r.events || []);
      addLog(`Timeline loaded: ${r.count} events`, 'info');
    } catch (e) { addLog(`Error: ${e.message}`, 'error'); }
    finally { setBusy(false); }
  };

  /* ───── derived state ───── */
  const encrypted  = status?.encrypted;
  const hasFiles   = (status?.file_count || 0) > 0;
  const alarm      = status?.defense_alarm;
  const riskPct    = Math.round((status?.risk_score || 0) * 100);

  const tabs = [
    { id: 'simulation', label: 'Simulation', icon: Zap },
    { id: 'defense',    label: 'Defense Ops', icon: ShieldCheck },
    { id: 'entropy',    label: 'Entropy Analysis', icon: BarChart3 },
    { id: 'forensics',  label: 'Forensics', icon: FileText },
    { id: 'keymanager', label: 'Key Vault', icon: Key },
    { id: 'network',    label: 'Network Sim', icon: Network },
    { id: 'pentest',    label: 'Pen-Test Lab', icon: Bug },
    { id: 'timeline',   label: 'Timeline', icon: Activity },
  ];

  if (loading) {
    return (
      <div className="flex items-center justify-center h-64">
        <div className="text-center space-y-3">
          <RefreshCw className="w-8 h-8 text-blue-500 animate-spin mx-auto" />
          <p className="text-sm text-slate-500">Connecting to Simulation Engine…</p>
        </div>
      </div>
    );
  }

  return (
    <div className="space-y-4">
      {/* ── Header ── */}
      <div className="flex flex-wrap items-start justify-between gap-3">
        <div>
          <h2 className="text-lg font-bold text-slate-900 flex items-center gap-2">
            <ShieldCheck className="w-5 h-5 text-blue-600" />
            CyberLab — Ransomware Simulation &amp; Defense
          </h2>
          <p className="text-xs text-slate-500 mt-0.5">
            Educational sandbox: simulate attacks, run defenses, analyse forensics — all within a safe isolated environment.
          </p>
        </div>
        <div className="flex items-center gap-2">
          {alarm && (
            <Badge color="red">🚨 ALARM ACTIVE</Badge>
          )}
          <Badge color={encrypted ? 'red' : (hasFiles ? 'green' : 'slate')}>
            {encrypted ? '🔒 Encrypted' : hasFiles ? '🟢 Ready' : 'No Sandbox'}
          </Badge>
          <Badge color="blue">AI Risk: {riskPct}%</Badge>
        </div>
      </div>

      {/* ── Status bar ── */}
      {status && (
        <div className="grid grid-cols-2 md:grid-cols-4 gap-3">
          {[
            { label: 'Files in Sandbox', value: status.file_count,  icon: HardDrive, color: 'text-blue-600' },
            { label: 'Attack Progress',  value: `${status.attack_progress}%`, icon: Zap, color: 'text-amber-500' },
            { label: 'Key Status',       value: status.key_status,  icon: Key,  color: 'text-emerald-600' },
            { label: 'Network',          value: status.network_running ? 'Active' : 'Idle', icon: Network, color: 'text-purple-600' },
          ].map(({ label, value, icon: Ic, color }) => (
            <div key={label} className="bg-white rounded-xl border border-slate-200 shadow-sm p-3 flex items-center gap-3">
              <Ic className={`w-5 h-5 shrink-0 ${color}`} />
              <div>
                <div className="text-xs text-slate-500">{label}</div>
                <div className="text-sm font-bold text-slate-800">{value ?? '—'}</div>
              </div>
            </div>
          ))}
        </div>
      )}

      {/* ── Tabs ── */}
      <div className="flex flex-wrap gap-1 bg-slate-100 rounded-xl p-1">
        {tabs.map(({ id, label, icon: Ic }) => (
          <button
            key={id}
            onClick={() => setActiveTab(id)}
            className={`flex items-center gap-1.5 px-3 py-1.5 rounded-lg text-xs font-medium transition-all ${
              activeTab === id
                ? 'bg-white text-blue-700 shadow-sm border border-slate-200'
                : 'text-slate-600 hover:text-slate-900 hover:bg-white/60'
            }`}
          >
            <Ic className="w-3.5 h-3.5" />
            {label}
          </button>
        ))}
      </div>

      <div className="grid grid-cols-1 xl:grid-cols-3 gap-4">
        {/* ── Main Panel ── */}
        <div className="xl:col-span-2 space-y-4">

          {/* ════════ TAB: Simulation ════════ */}
          {activeTab === 'simulation' && (
            <div className="space-y-4">
              {/* Setup */}
              <Card title="1 · Sandbox Setup" icon={HardDrive} iconColor="text-blue-600">
                <div className="space-y-3">
                  <p className="text-xs text-slate-500">Create isolated mock files for the simulation. Files are <strong>only</strong> written to the backend's internal sandbox directory.</p>
                  <div className="flex flex-wrap gap-3 items-end">
                    <div>
                      <label className="block text-xs text-slate-600 mb-1">File Count</label>
                      <select
                        className="border border-slate-200 rounded-lg text-xs px-2 py-1.5 bg-white text-slate-800"
                        value={fileCount}
                        onChange={e => setFileCount(Number(e.target.value))}
                      >
                        {[5, 10, 20, 30, 50].map(n => <option key={n} value={n}>{n} files</option>)}
                      </select>
                    </div>
                    <Btn onClick={handleSetup} disabled={busy} variant="primary">
                      <HardDrive className="w-3.5 h-3.5" /> Setup Sandbox
                    </Btn>
                    <Btn onClick={handleBackup} disabled={busy || !hasFiles} variant="ghost">
                      <Database className="w-3.5 h-3.5" /> Create Backup
                    </Btn>
                    <Btn onClick={handleRestore} disabled={busy} variant="ghost">
                      <RefreshCw className="w-3.5 h-3.5" /> Restore Backup
                    </Btn>
                  </div>
                  {hasFiles && (
                    <div className="text-xs text-slate-500 bg-slate-50 rounded-lg p-2">
                      Sandbox has <strong className="text-slate-800">{status.file_count}</strong> files  ·  Encrypted: <strong className={encrypted ? 'text-red-600' : 'text-emerald-600'}>{encrypted ? 'Yes' : 'No'}</strong>
                    </div>
                  )}
                </div>
              </Card>

              {/* Attack */}
              <Card title="2 · Launch Ransomware Attack" icon={Zap} iconColor="text-red-500">
                <div className="space-y-3">
                  <div className="grid grid-cols-3 gap-2">
                    {[
                      { id: 'standard', label: 'Standard', desc: 'Sequential encryption' },
                      { id: 'burst',    label: 'Burst',    desc: 'Parallel / LockBit-style' },
                      { id: 'stealth',  label: 'Stealth',  desc: 'Slow & randomised' },
                    ].map(m => (
                      <button
                        key={m.id}
                        onClick={() => setAttackMode(m.id)}
                        className={`p-2.5 rounded-lg border text-left transition-all ${
                          attackMode === m.id
                            ? 'border-red-400 bg-red-50 text-red-700'
                            : 'border-slate-200 bg-white text-slate-600 hover:border-slate-300'
                        }`}
                      >
                        <div className="text-xs font-semibold">{m.label}</div>
                        <div className="text-[10px] text-current opacity-70 mt-0.5">{m.desc}</div>
                      </button>
                    ))}
                  </div>

                  {status?.attack_progress > 0 && status?.attack_progress < 100 && (
                    <div className="space-y-1">
                      <div className="text-xs text-slate-500">Progress: {status.attack_progress}%</div>
                      <ProgressBar value={status.attack_progress} color="red" />
                    </div>
                  )}

                  <div className="flex flex-wrap gap-2">
                    <Btn
                      onClick={handleLaunch}
                      disabled={busy || !hasFiles || encrypted}
                      variant="danger"
                    >
                      <Play className="w-3.5 h-3.5" />
                      Launch {attackMode.charAt(0).toUpperCase() + attackMode.slice(1)} Attack
                    </Btn>
                    <Btn
                      onClick={handleDecrypt}
                      disabled={busy || !encrypted}
                      variant="success"
                    >
                      <CheckCircle className="w-3.5 h-3.5" /> Decrypt / Recover
                    </Btn>
                  </div>

                  {alarm && (
                    <div className="flex items-center gap-2 bg-red-50 border border-red-200 rounded-lg px-3 py-2 text-xs text-red-700">
                      <AlertTriangle className="w-3.5 h-3.5 shrink-0" />
                      <span><strong>DEFENSE ALARM TRIGGERED</strong> — Ransomware activity detected! AI risk score: {riskPct}%</span>
                    </div>
                  )}
                </div>
              </Card>
            </div>
          )}

          {/* ════════ TAB: Defense ════════ */}
          {activeTab === 'defense' && (
            <Card title="Defense Operations Center" icon={ShieldCheck} iconColor="text-emerald-600">
              <div className="space-y-4">
                <p className="text-xs text-slate-500">Configure active defenses: honeypots, AI anomaly detection, behavior monitoring.</p>
                <div className="grid grid-cols-2 gap-3">
                  {[
                    { label: 'Alarm Status',    value: alarm ? '🚨 ACTIVE' : 'Quiet',   color: alarm ? 'text-red-600' : 'text-emerald-600' },
                    { label: 'AI Risk Score',   value: `${riskPct}%`,                    color: riskPct > 75 ? 'text-red-600' : riskPct > 40 ? 'text-amber-600' : 'text-emerald-600' },
                    { label: 'Honeypots',       value: status?.honeypots_deployed ? 'Deployed' : 'Off', color: status?.honeypots_deployed ? 'text-blue-600' : 'text-slate-400' },
                    { label: 'Timeline Events', value: status?.timeline_count,            color: 'text-blue-600' },
                  ].map(({ label, value, color }) => (
                    <div key={label} className="bg-slate-50 rounded-lg p-3 border border-slate-200">
                      <div className="text-xs text-slate-500">{label}</div>
                      <div className={`text-sm font-bold mt-0.5 ${color}`}>{value ?? '—'}</div>
                    </div>
                  ))}
                </div>
                <div className="space-y-2">
                  <div className="text-xs font-medium text-slate-700">AI Risk Level</div>
                  <ProgressBar value={riskPct} color={riskPct > 75 ? 'red' : riskPct > 40 ? 'amber' : 'green'} />
                  <div className="text-xs text-slate-400">{riskPct}% — {riskPct > 75 ? 'Critical' : riskPct > 40 ? 'Elevated' : 'Normal'}</div>
                </div>
                <div className="flex flex-wrap gap-2">
                  <Btn
                    onClick={() => act(
                      () => configureDefense({ honeypots: true, auto_restore: false, threshold_rate: 10 }),
                      'Honeypots deployed & defense active'
                    )}
                    disabled={busy}
                    variant="primary"
                  >
                    <Eye className="w-3.5 h-3.5" /> Deploy Honeypots
                  </Btn>
                </div>
                {/* Metrics */}
                {status?.metrics && (
                  <div className="bg-slate-50 rounded-lg p-3 border border-slate-200 space-y-2">
                    <div className="text-xs font-medium text-slate-700">Live Metrics</div>
                    <div className="grid grid-cols-2 gap-2 text-xs">
                      <span className="text-slate-500">CPU Usage</span><span className="font-semibold">{status.metrics.cpu?.toFixed(1) ?? '—'}%</span>
                      <span className="text-slate-500">RAM Usage</span><span className="font-semibold">{status.metrics.ram?.toFixed(1) ?? '—'}%</span>
                      <span className="text-slate-500">Encryption Rate</span><span className="font-semibold">{status.metrics.encryption_rate?.toFixed(1) ?? '—'} files/s</span>
                      <span className="text-slate-500">Files Encrypted</span><span className="font-semibold">{status.metrics.files_total ?? 0}</span>
                    </div>
                  </div>
                )}
              </div>
            </Card>
          )}

          {/* ════════ TAB: Entropy ════════ */}
          {activeTab === 'entropy' && (
            <Card title="Entropy Analysis" icon={BarChart3} iconColor="text-purple-600">
              <div className="space-y-3">
                <p className="text-xs text-slate-500">Shannon entropy measures file randomness. Encrypted files approach 8.0 bits — a key ransomware indicator.</p>
                <Btn onClick={handleEntropyAnalysis} disabled={busy || !hasFiles} variant="primary">
                  <BarChart3 className="w-3.5 h-3.5" /> Analyse Entropy
                </Btn>
                {entropyData && (
                  <div className="space-y-2">
                    <div className="text-xs text-slate-500">Average entropy: <strong className="text-slate-800">{entropyData.average_entropy}</strong> bits</div>
                    <div className="max-h-72 overflow-y-auto space-y-1.5 pr-1">
                      {entropyData.files.map((f, i) => (
                        <div key={i} className={`flex items-center gap-2 rounded-lg p-2 border ${f.suspect ? 'bg-red-50 border-red-200' : 'bg-slate-50 border-slate-200'}`}>
                          <FileWarning className={`w-3.5 h-3.5 shrink-0 ${f.suspect ? 'text-red-500' : 'text-slate-400'}`} />
                          <span className="text-xs font-mono text-slate-700 truncate flex-1">{f.file}</span>
                          <span className="text-xs font-semibold text-slate-600">{f.entropy}</span>
                          <Badge color={f.suspect ? 'red' : 'green'}>{f.classification}</Badge>
                        </div>
                      ))}
                    </div>
                  </div>
                )}
                {!entropyData && !busy && (
                  <div className="text-center py-8 text-slate-400 text-xs">
                    Click "Analyse Entropy" to scan sandbox files.
                  </div>
                )}
              </div>
            </Card>
          )}

          {/* ════════ TAB: Forensics ════════ */}
          {activeTab === 'forensics' && (
            <div className="space-y-4">
              <Card title="Binary Diff & File Analysis" icon={FileText} iconColor="text-blue-600">
                <div className="space-y-3">
                  <p className="text-xs text-slate-500">Compare current sandbox files against latest backup snapshot. Identifies compromised files and entropy spikes.</p>
                  <Btn onClick={handleForensics} disabled={busy} variant="primary">
                    <FileText className="w-3.5 h-3.5" /> Run Forensic Analysis
                  </Btn>
                  {forensicReport && (
                    <div className="space-y-2">
                      <div className="text-xs text-slate-500">Analysed {forensicReport.files_analyzed} files</div>
                      <div className="max-h-60 overflow-y-auto space-y-1.5 pr-1">
                        {forensicReport.compromised.map((f, i) => (
                          <div key={i} className={`rounded-lg p-2.5 border text-xs ${f.status === 'COMPROMISED' ? 'bg-red-50 border-red-200' : 'bg-emerald-50 border-emerald-200'}`}>
                            <div className="flex items-center justify-between">
                              <span className="font-mono font-semibold text-slate-700">{f.filename}</span>
                              <Badge color={f.status === 'COMPROMISED' ? 'red' : 'green'}>{f.status}</Badge>
                            </div>
                            <div className="text-slate-500 mt-1 space-x-3">
                              <span>Original: {f.original_size}B</span>
                              <span>Current: {f.current_size}B</span>
                              <span>Entropy: {f.entropy}</span>
                            </div>
                          </div>
                        ))}
                      </div>
                    </div>
                  )}
                </div>
              </Card>
              <Card title="Memory Dump Capture" icon={Cpu} iconColor="text-amber-500">
                <div className="space-y-3">
                  <p className="text-xs text-slate-500">Simulate a RAM artifact capture to identify in-memory ransomware strings and I/O patterns.</p>
                  <Btn onClick={handleMemDump} disabled={busy} variant="amber">
                    <Cpu className="w-3.5 h-3.5" /> Capture Memory Dump
                  </Btn>
                  {memDump && (
                    <div className="bg-slate-900 text-green-400 font-mono text-xs rounded-lg p-3 space-y-1">
                      <div className="text-slate-400">Dump ID: {memDump.dump_id}</div>
                      <div className="text-yellow-400 mt-2">Suspicious Strings:</div>
                      {memDump.suspicious_strings.map((s, i) => <div key={i}>  › {s}</div>)}
                      <div className="text-yellow-400 mt-2">I/O Patterns:</div>
                      {memDump.io_patterns.map((s, i) => <div key={i}>  › {s}</div>)}
                      <div className="text-yellow-400 mt-2">Processes:</div>
                      {memDump.processes?.map((p, i) => <div key={i}>  [{p.pid}] {p.name} — <span className={p.status === 'RUNNING' ? 'text-red-400' : 'text-orange-400'}>{p.status}</span></div>)}
                    </div>
                  )}
                </div>
              </Card>
            </div>
          )}

          {/* ════════ TAB: Key Manager ════════ */}
          {activeTab === 'keymanager' && (
            <Card title="Key Vault & Lifecycle Management" icon={Key} iconColor="text-amber-500">
              <div className="space-y-3">
                <p className="text-xs text-slate-500">Fernet symmetric key management with rotation and archival — simulates enterprise key lifecycle.</p>
                <div className="flex gap-2">
                  <Btn onClick={handleKeyStatus} disabled={busy} variant="ghost">
                    <Key className="w-3.5 h-3.5" /> Check Key Status
                  </Btn>
                  <Btn onClick={handleKeyRotate} disabled={busy} variant="amber">
                    <RefreshCw className="w-3.5 h-3.5" /> Rotate Key
                  </Btn>
                </div>
                {keyInfo && (
                  <div className="bg-slate-50 rounded-lg p-3 border border-slate-200 space-y-2 text-xs">
                    <div className="flex items-center justify-between">
                      <span className="text-slate-500">Status</span>
                      <Badge color={keyInfo.status?.includes('Active') ? 'green' : 'red'}>{keyInfo.status}</Badge>
                    </div>
                    <div className="flex items-center justify-between">
                      <span className="text-slate-500">Age</span>
                      <span className="font-semibold text-slate-700">{keyInfo.age_seconds != null ? `${keyInfo.age_seconds}s` : keyInfo.age}</span>
                    </div>
                    {keyInfo.key_id && (
                      <div className="flex items-center justify-between">
                        <span className="text-slate-500">Key ID</span>
                        <span className="font-mono text-slate-700 text-[10px]">{keyInfo.key_id}</span>
                      </div>
                    )}
                    {keyInfo.archived_keys?.length > 0 && (
                      <div>
                        <div className="text-slate-500 mb-1">Archived Keys ({keyInfo.archived_keys.length})</div>
                        <div className="max-h-28 overflow-y-auto space-y-0.5">
                          {keyInfo.archived_keys.map((k, i) => (
                            <div key={i} className="font-mono text-slate-500 text-[10px] bg-white px-2 py-0.5 rounded border border-slate-200">{k}</div>
                          ))}
                        </div>
                      </div>
                    )}
                  </div>
                )}
              </div>
            </Card>
          )}

          {/* ════════ TAB: Network ════════ */}
          {activeTab === 'network' && (
            <Card title="Network Simulator" icon={Network} iconColor="text-blue-600">
              <div className="space-y-3">
                <p className="text-xs text-slate-500">Simulates C2 beacons, data exfiltration and lateral movement traffic typical of ransomware post-infection.</p>
                <div className="flex gap-2">
                  <Btn onClick={handleToggleNetwork} disabled={busy} variant={status?.network_running ? 'danger' : 'primary'}>
                    {status?.network_running ? <Square className="w-3.5 h-3.5" /> : <Play className="w-3.5 h-3.5" />}
                    {status?.network_running ? 'Stop Network' : 'Start Network'}
                  </Btn>
                  <Btn onClick={handleNetworkRefresh} disabled={busy} variant="ghost">
                    <RefreshCw className="w-3.5 h-3.5" /> Fetch Events
                  </Btn>
                </div>
                {networkEvents.length > 0 && (
                  <div className="max-h-72 overflow-y-auto space-y-1.5 pr-1">
                    {networkEvents.map((ev, i) => (
                      <div key={i} className={`rounded-lg p-2 border text-xs font-mono ${
                        ev.severity === 'critical' ? 'bg-red-50 border-red-200' :
                        ev.severity === 'high'     ? 'bg-amber-50 border-amber-200' :
                        'bg-slate-50 border-slate-200'
                      }`}>
                        <div className="flex items-center justify-between">
                          <Badge color={ev.severity === 'critical' ? 'red' : ev.severity === 'high' ? 'amber' : 'slate'}>{ev.type}</Badge>
                          <span className="text-slate-400 text-[10px]">{ev.timestamp?.slice(11, 19)}</span>
                        </div>
                        <div className="mt-1 text-slate-600">{ev.src} → {ev.dst}</div>
                        <div className="text-slate-400">{ev.protocol} · {ev.size}</div>
                      </div>
                    ))}
                  </div>
                )}
                {networkEvents.length === 0 && (
                  <div className="text-center py-8 text-slate-400 text-xs">
                    {status?.network_running ? 'Click "Fetch Events" to pull traffic' : 'Start network simulation first'}
                  </div>
                )}
              </div>
            </Card>
          )}

          {/* ════════ TAB: Pen-Test ════════ */}
          {activeTab === 'pentest' && (
            <Card title="Penetration Testing Lab" icon={Bug} iconColor="text-red-500">
              <div className="space-y-3">
                <p className="text-xs text-slate-500">Automated vulnerability scanning and exploit simulation against the sandbox environment.</p>
                <Btn onClick={handlePentest} disabled={busy} variant="danger">
                  <Radar className="w-3.5 h-3.5" /> Run Vulnerability Scan
                </Btn>
                {pentestResults && (
                  <div className="space-y-2">
                    <div className="flex items-center justify-between text-xs text-slate-500">
                      <span>{pentestResults.findings?.length} findings</span>
                      <Badge color={pentestResults.threat_score > 7 ? 'red' : pentestResults.threat_score > 4 ? 'amber' : 'green'}>
                        Threat Score: {pentestResults.threat_score}
                      </Badge>
                    </div>
                    {pentestResults.findings?.map((f, i) => (
                      <div key={i} className="flex items-center gap-2 bg-slate-50 rounded-lg p-2.5 border border-slate-200">
                        <div className="flex-1 min-w-0">
                          <div className="text-xs font-semibold text-slate-800">{f.name}</div>
                          <div className="text-[11px] text-slate-500 mt-0.5">{f.description}</div>
                        </div>
                        <div className="flex items-center gap-1.5 shrink-0">
                          <Badge color={f.severity === 'High' ? 'red' : f.severity === 'Medium' ? 'amber' : 'slate'}>{f.severity}</Badge>
                          <Btn onClick={() => handleExploit(f.id)} disabled={busy} variant="ghost" size="sm">
                            <ChevronRight className="w-3 h-3" /> Exploit
                          </Btn>
                        </div>
                      </div>
                    ))}
                  </div>
                )}
              </div>
            </Card>
          )}

          {/* ════════ TAB: Timeline ════════ */}
          {activeTab === 'timeline' && (
            <Card title="Attack Chain Timeline" icon={Activity} iconColor="text-blue-600">
              <div className="space-y-3">
                <div className="flex gap-2">
                  <Btn onClick={handleTimeline} disabled={busy} variant="primary">
                    <Activity className="w-3.5 h-3.5" /> Load Timeline
                  </Btn>
                  <span className="text-xs text-slate-400 self-center">{timeline.length} events recorded</span>
                </div>
                {timeline.length > 0 ? (
                  <div className="relative max-h-96 overflow-y-auto pr-1">
                    <div className="absolute left-3.5 top-0 bottom-0 w-px bg-slate-200" />
                    <div className="space-y-3 pl-8">
                      {timeline.map((ev, i) => (
                        <div key={i} className="relative">
                          <div className={`absolute -left-[21px] w-3 h-3 rounded-full border-2 border-white ${
                            ev.entity === 'DefenseSystem' ? 'bg-red-500' :
                            ev.entity === 'EncryptionEngine' ? 'bg-amber-500' :
                            ev.entity === 'BackupEngine' ? 'bg-emerald-500' :
                            'bg-blue-500'
                          }`} />
                          <div className="bg-slate-50 rounded-lg border border-slate-200 p-2">
                            <div className="flex items-center justify-between gap-2 text-xs">
                              <Badge color={
                                ev.entity === 'DefenseSystem' ? 'red' :
                                ev.entity === 'EncryptionEngine' ? 'amber' :
                                ev.entity === 'BackupEngine' ? 'green' : 'blue'
                              }>{ev.entity}</Badge>
                              <span className="text-slate-400 font-mono text-[10px]">{ev.timestamp?.slice(11, 19)}</span>
                            </div>
                            <div className="text-xs text-slate-700 font-semibold mt-1">{ev.action}</div>
                            {ev.details && <div className="text-[11px] text-slate-500 mt-0.5 font-mono">{ev.details}</div>}
                          </div>
                        </div>
                      ))}
                    </div>
                  </div>
                ) : (
                  <div className="text-center py-8 text-slate-400 text-xs">
                    Run a simulation first, then load the timeline.
                  </div>
                )}
              </div>
            </Card>
          )}
        </div>

        {/* ── Right Panel: Console Log ── */}
        <div className="space-y-3">
          <Card title="Simulation Console" icon={Terminal} iconColor="text-slate-600">
            <div
              ref={logRef}
              className="bg-slate-900 rounded-lg p-3 h-72 overflow-y-auto font-mono text-xs space-y-1"
            >
              {log.length === 0 && (
                <div className="text-slate-500">Console ready. Run an action to see output.</div>
              )}
              {log.map((entry, i) => (
                <div
                  key={i}
                  className={
                    entry.type === 'error'   ? 'text-red-400' :
                    entry.type === 'success' ? 'text-emerald-400' :
                    'text-slate-300'
                  }
                >
                  <span className="text-slate-500">[{entry.ts}]</span> {entry.msg}
                </div>
              ))}
            </div>
            <div className="mt-2 text-[10px] text-slate-400 text-right">Last {log.length} entries</div>
          </Card>

          {/* Quick Reference */}
          <Card title="Attack Flow Reference" icon={Radar} iconColor="text-blue-500">
            <div className="space-y-1.5 text-xs">
              {[
                { step: '1', label: 'Setup Sandbox', desc: 'Create mock files' },
                { step: '2', label: 'Create Backup',  desc: 'Snapshot before attack' },
                { step: '3', label: 'Launch Attack',  desc: 'Encrypt sandbox files' },
                { step: '4', label: 'Analyse Entropy', desc: 'Detect encrypted files' },
                { step: '5', label: 'Run Forensics', desc: 'Compare with backup' },
                { step: '6', label: 'Restore Backup', desc: 'Recover clean state' },
              ].map(({ step, label, desc }) => (
                <div key={step} className="flex items-start gap-2">
                  <div className="w-5 h-5 rounded-full bg-blue-100 text-blue-700 text-[10px] font-bold flex items-center justify-center shrink-0 mt-0.5">{step}</div>
                  <div>
                    <div className="font-semibold text-slate-700">{label}</div>
                    <div className="text-slate-400">{desc}</div>
                  </div>
                </div>
              ))}
            </div>
          </Card>

          {/* Safety notice */}
          <div className="bg-amber-50 border border-amber-200 rounded-xl p-3 text-xs text-amber-700 space-y-1">
            <div className="flex items-center gap-1.5 font-semibold">
              <Lock className="w-3.5 h-3.5" /> Educational Use Only
            </div>
            <p>All operations run on mock files inside the backend sandbox directory. No real files are ever touched.</p>
          </div>
        </div>
      </div>
    </div>
  );
}
