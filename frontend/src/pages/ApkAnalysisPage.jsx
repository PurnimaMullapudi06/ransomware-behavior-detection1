import React, { useState } from 'react';
import {
  UploadCloud,
  FileCheck,
  ShieldAlert,
  ShieldCheck,
  AlertTriangle,
  Play,
  ArrowRight,
  Download,
  CheckCircle,
  Eye,
  Loader2,
  XCircle
} from 'lucide-react';
import { uploadApk, analyzeApk, analyzeSampleApk, getReportDownloadUrl } from '../services/api';

const ANALYSIS_STEPS = [
  { step: 1, label: 'Uploading APK & Computing SHA-256' },
  { step: 2, label: 'Disassembling Manifest & DEX Bytecode' },
  { step: 3, label: 'Behavioral Scoring & PDF Report Generation' },
];

export default function ApkAnalysisPage({ onNavigateTab, onSelectApkResult }) {
  const [file, setFile] = useState(null);
  const [isUploading, setIsUploading] = useState(false);
  const [isAnalyzing, setIsAnalyzing] = useState(false);
  const [simulateDynamic, setSimulateDynamic] = useState(true);
  const [currentStep, setCurrentStep] = useState(0); // 0: Idle, 1: Uploading, 2: Analyzing, 3: Completed
  const [statusMessage, setStatusMessage] = useState('');
  const [analysisResult, setAnalysisResult] = useState(null);
  const [error, setError] = useState(null);

  const acceptSelectedFile = (selectedFile) => {
    if (!selectedFile) return;
    const lower = selectedFile.name.toLowerCase();
    if (lower.endsWith('.apk') || lower.endsWith('.zip')) {
      setFile(selectedFile);
      setError(null);
      setAnalysisResult(null);
      setCurrentStep(0);
      setStatusMessage('');
    } else {
      setFile(null);
      setError('Please upload a valid Android APK file (.apk or .zip archive).');
    }
  };

  const handleFileDrop = (e) => {
    e.preventDefault();
    if (e.dataTransfer.files && e.dataTransfer.files[0]) {
      acceptSelectedFile(e.dataTransfer.files[0]);
    }
  };

  const handleFileSelect = (e) => {
    if (e.target.files && e.target.files[0]) {
      acceptSelectedFile(e.target.files[0]);
    }
  };

  const handleUploadAndAnalyze = async () => {
    if (!file) {
      setError('Please select or drop an Android .apk file first.');
      return;
    }

    setIsUploading(true);
    setIsAnalyzing(false);
    setError(null);
    setAnalysisResult(null);
    setCurrentStep(1);
    setStatusMessage(`Uploading ${file.name} (${Math.max(1, Math.round(file.size / 1024))} KB) to backend...`);

    try {
      // 1. Upload APK
      const uploadRes = await uploadApk(file);
      if (!uploadRes || !uploadRes.id) {
        throw new Error('Backend upload response did not include a valid APK ID.');
      }

      setIsUploading(false);
      setIsAnalyzing(true);
      setCurrentStep(2);
      setStatusMessage(`Disassembling AndroidManifest.xml & classes.dex for APK #${uploadRes.id}...`);

      // 2. Run Comprehensive Analysis
      const analysisRes = await analyzeApk(uploadRes.id, simulateDynamic);
      setAnalysisResult(analysisRes);
      setCurrentStep(3);
      setStatusMessage('Forensic analysis completed.');
      if (onSelectApkResult) {
        onSelectApkResult(analysisRes);
      }
    } catch (err) {
      setError(err.message || 'Analysis encountered an unexpected error.');
      setCurrentStep(0);
      setStatusMessage('');
    } finally {
      setIsUploading(false);
      setIsAnalyzing(false);
    }
  };

  const handleSimulateSample = async (sampleType) => {
    setError(null);
    setAnalysisResult(null);
    setIsAnalyzing(true);
    setCurrentStep(2);
    setStatusMessage(`Loading and analyzing built-in ${sampleType} sample APK...`);

    try {
      const analysisRes = await analyzeSampleApk(sampleType, simulateDynamic);
      setAnalysisResult(analysisRes);
      setCurrentStep(3);
      setStatusMessage('Sample APK analysis completed.');
      if (onSelectApkResult) {
        onSelectApkResult(analysisRes);
      }
    } catch (err) {
      setError(err.message || 'Error executing sample analysis.');
      setCurrentStep(0);
      setStatusMessage('');
    } finally {
      setIsAnalyzing(false);
    }
  };

  const isBusy = isUploading || isAnalyzing;

  return (
    <div className="space-y-6">
      {/* Header */}
      <div>
        <h2 className="text-xl font-extrabold text-slate-900 flex items-center gap-2">
          <ShieldAlert className="w-5 h-5 text-blue-600" />
          Android Application Static &amp; Behavioral Analysis
        </h2>
        <p className="text-xs text-slate-600 mt-1">
          Disassembles AndroidManifest.xml, scans Dalvik classes.dex byte streams, evaluates dynamic behavioral telemetry, and infers risk classification via the Federated Global Model.
        </p>
      </div>

      {/* Preset Test APK Buttons */}
      <div className="bg-white border border-slate-200 p-4 rounded-xl shadow-sm">
        <div className="text-xs font-semibold text-slate-700 mb-3 flex items-center justify-between">
          <span>Fast-Test Sample Pre-Loads (Real Sample APKs on Backend):</span>
          <span className="text-[10px] text-blue-700 bg-blue-50 border border-blue-200 px-2 py-0.5 rounded font-mono font-semibold">Isolated Safe Emulation</span>
        </div>
        <div className="grid grid-cols-1 md:grid-cols-3 gap-3">
          <button
            type="button"
            onClick={() => handleSimulateSample('wannalocker')}
            disabled={isBusy}
            className="p-3 bg-red-50/70 hover:bg-red-50 disabled:opacity-50 border border-red-200 rounded-xl text-left transition flex items-start space-x-3 group"
          >
            <div className="p-2 bg-red-100 rounded-lg text-red-600 mt-0.5">
              <ShieldAlert className="w-4 h-4" />
            </div>
            <div>
              <div className="text-xs font-bold text-slate-900 group-hover:text-red-700">Android.WannaLocker.apk</div>
              <div className="text-[11px] text-slate-600">Crypto-Ransomware (AES Cipher + Mass renameTo *.wncry)</div>
            </div>
          </button>

          <button
            type="button"
            onClick={() => handleSimulateSample('police')}
            disabled={isBusy}
            className="p-3 bg-amber-50/70 hover:bg-amber-50 disabled:opacity-50 border border-amber-200 rounded-xl text-left transition flex items-start space-x-3 group"
          >
            <div className="p-2 bg-amber-100 rounded-lg text-amber-600 mt-0.5">
              <AlertTriangle className="w-4 h-4" />
            </div>
            <div>
              <div className="text-xs font-bold text-slate-900 group-hover:text-amber-700">FederalPenalty_Locker.apk</div>
              <div className="text-[11px] text-slate-600">LockScreen Ransomware (DeviceAdmin + Fullscreen Overlay)</div>
            </div>
          </button>

          <button
            type="button"
            onClick={() => handleSimulateSample('calculator')}
            disabled={isBusy}
            className="p-3 bg-emerald-50/70 hover:bg-emerald-50 disabled:opacity-50 border border-emerald-200 rounded-xl text-left transition flex items-start space-x-3 group"
          >
            <div className="p-2 bg-emerald-100 rounded-lg text-emerald-600 mt-0.5">
              <ShieldCheck className="w-4 h-4" />
            </div>
            <div>
              <div className="text-xs font-bold text-slate-900 group-hover:text-emerald-700">ScientificCalculator.apk</div>
              <div className="text-[11px] text-slate-600">Benign Clean Application (Standard Play Store baseline)</div>
            </div>
          </button>
        </div>
      </div>

      {/* Drag & Drop Upload Zone */}
      <div
        onDragOver={(e) => e.preventDefault()}
        onDrop={handleFileDrop}
        className="border-2 border-dashed border-slate-300 hover:border-blue-500 bg-white p-8 rounded-2xl text-center transition flex flex-col items-center justify-center space-y-4 shadow-sm"
      >
        <div className="w-16 h-16 bg-blue-50 border border-blue-200 rounded-2xl flex items-center justify-center text-blue-600">
          <UploadCloud className="w-8 h-8" />
        </div>

        <div>
          <h3 className="text-sm font-bold text-slate-900">Drag &amp; Drop Target Android APK</h3>
          <p className="text-xs text-slate-500 mt-1">Accepts standard .apk packages or application ZIP bundles</p>
        </div>

        <div className="flex items-center space-x-3">
          <label className="cursor-pointer px-4 py-2 bg-slate-100 hover:bg-slate-200 border border-slate-300 rounded-lg text-xs font-semibold text-slate-800 transition">
            <span>Browse Local File</span>
            <input
              type="file"
              accept=".apk,.zip"
              onClick={(e) => { e.target.value = ''; }}
              onChange={handleFileSelect}
              className="hidden"
            />
          </label>
        </div>

        {file && (
          <div className="p-3 bg-blue-50 border border-blue-200 rounded-xl flex items-center space-x-3 text-xs text-slate-800">
            <FileCheck className="w-4 h-4 text-blue-600" />
            <span className="font-mono font-semibold text-slate-900">{file.name}</span>
            <span className="text-slate-500">({Math.max(1, Math.round(file.size / 1024))} KB)</span>
          </div>
        )}

        {/* Dynamic Telemetry Toggle */}
        <div className="flex items-center space-x-2 pt-2 text-xs text-slate-700">
          <input
            type="checkbox"
            id="dyn_toggle"
            checked={simulateDynamic}
            onChange={(e) => setSimulateDynamic(e.target.checked)}
            className="rounded bg-white border-slate-300 text-blue-600 focus:ring-blue-500"
          />
          <label htmlFor="dyn_toggle" className="cursor-pointer">
            Include Isolated Dynamic Behavioral Telemetry Simulation (File I/O burst rate, Entropy, Overlay detection)
          </label>
        </div>

        {/* Live Progress Pipeline Indicator */}
        {(isBusy || currentStep > 0) && (
          <div className="w-full max-w-xl bg-slate-50 border border-slate-200 rounded-xl p-4 text-left space-y-3">
            <div className="flex items-center justify-between text-xs">
              <span className="font-semibold text-slate-800 flex items-center gap-2">
                {isBusy ? (
                  <Loader2 className="w-4 h-4 text-blue-600 animate-spin" />
                ) : (
                  <CheckCircle className="w-4 h-4 text-emerald-600" />
                )}
                <span>{statusMessage || 'Processing...'}</span>
              </span>
              <span className="font-mono text-[11px] text-slate-500">Step {currentStep} / 3</span>
            </div>
            <div className="grid grid-cols-3 gap-2">
              {ANALYSIS_STEPS.map((s) => {
                const done = currentStep > s.step || currentStep === 3;
                const active = currentStep === s.step && isBusy;
                return (
                  <div
                    key={s.step}
                    className={`p-2 rounded-lg border text-[11px] font-medium transition ${
                      done
                        ? 'bg-emerald-50 border-emerald-200 text-emerald-800'
                        : active
                          ? 'bg-blue-50 border-blue-300 text-blue-800'
                          : 'bg-white border-slate-200 text-slate-400'
                    }`}
                  >
                    <div className="font-mono font-bold text-[10px]">0{s.step}</div>
                    <div className="truncate">{s.label}</div>
                  </div>
                );
              })}
            </div>
          </div>
        )}

        {error && (
          <div className="w-full max-w-xl p-3 bg-red-50 border border-red-200 rounded-xl text-red-700 text-xs flex items-start gap-2 text-left">
            <XCircle className="w-4 h-4 text-red-600 shrink-0 mt-0.5" />
            <div>
              <div className="font-bold">Analysis Failed</div>
              <div className="mt-0.5">{error}</div>
            </div>
          </div>
        )}

        <button
          type="button"
          onClick={handleUploadAndAnalyze}
          disabled={!file || isBusy}
          className="px-6 py-2.5 bg-blue-600 hover:bg-blue-700 disabled:opacity-50 disabled:cursor-not-allowed text-white font-semibold text-xs rounded-xl shadow-sm shadow-blue-600/20 flex items-center space-x-2 transition"
        >
          {isBusy ? <Loader2 className="w-4 h-4 animate-spin" /> : <Play className="w-4 h-4" />}
          <span>
            {isUploading
              ? 'Uploading Package...'
              : isAnalyzing
                ? 'Executing Disassembly & Telemetry...'
                : 'Start Forensic Analysis'}
          </span>
        </button>
      </div>

      {/* Analysis Results Display */}
      {analysisResult && (
        <div className="bg-white border border-slate-200 p-6 rounded-2xl shadow-sm space-y-6">
          {/* Verdict Banner */}
          <div className="flex flex-col md:flex-row md:items-center justify-between gap-4 p-5 rounded-xl border bg-slate-50" style={{
            borderColor: analysisResult.classification === 'Ransomware' ? '#fca5a5' : (analysisResult.classification === 'Benign' ? '#86efac' : '#fcd34d')
          }}>
            <div className="flex items-center space-x-4">
              <div className="p-3 rounded-xl" style={{
                backgroundColor: analysisResult.classification === 'Ransomware' ? '#fee2e2' : (analysisResult.classification === 'Benign' ? '#dcfce7' : '#fef3c7'),
                color: analysisResult.classification === 'Ransomware' ? '#dc2626' : (analysisResult.classification === 'Benign' ? '#16a34a' : '#d97706')
              }}>
                {analysisResult.classification === 'Ransomware' ? <ShieldAlert className="w-8 h-8" /> : <ShieldCheck className="w-8 h-8" />}
              </div>
              <div>
                <div className="text-xs uppercase font-mono tracking-wider text-slate-500">Classification Verdict</div>
                <div className="text-2xl font-black text-slate-900 flex items-center gap-2 flex-wrap">
                  <span>{analysisResult.classification.toUpperCase()}</span>
                  <span className="text-xs px-2 py-0.5 rounded font-mono font-bold border" style={{
                    backgroundColor: analysisResult.classification === 'Ransomware' ? '#fef2f2' : '#f0fdf4',
                    borderColor: analysisResult.classification === 'Ransomware' ? '#fecaca' : '#bbf7d0',
                    color: analysisResult.classification === 'Ransomware' ? '#b91c1c' : '#15803d'
                  }}>
                    {Math.round(analysisResult.confidence * 100)}% Confidence
                  </span>
                </div>
                <div className="text-xs text-slate-500 font-mono mt-0.5">
                  Package: <span className="text-slate-800 font-semibold">{analysisResult.package_name || file?.name}</span>
                  {analysisResult.target_sdk ? ` · SDK ${analysisResult.target_sdk}` : ''}
                </div>
                {analysisResult.sha256 && (
                  <div className="text-[10px] text-slate-400 font-mono mt-0.5 truncate max-w-md">
                    SHA-256: {analysisResult.sha256}
                  </div>
                )}
              </div>
            </div>

            <div className="flex items-center space-x-4">
              <div className="text-right">
                <div className="text-xs text-slate-500 uppercase font-mono">Composite Risk Score</div>
                <div className="text-3xl font-black font-mono" style={{
                  color: analysisResult.risk_score >= 70 ? '#dc2626' : (analysisResult.risk_score >= 40 ? '#d97706' : '#059669')
                }}>
                  {analysisResult.risk_score} <span className="text-xs text-slate-400">/ 100</span>
                </div>
              </div>

              <a
                href={getReportDownloadUrl(analysisResult.report_uuid || analysisResult.report_id || analysisResult.id)}
                target="_blank"
                rel="noreferrer"
                className="px-4 py-2.5 bg-blue-600 hover:bg-blue-700 text-white rounded-lg text-xs font-semibold flex items-center space-x-2 shadow-sm shadow-blue-600/20 transition"
              >
                <Download className="w-4 h-4" />
                <span>PDF Report</span>
              </a>
            </div>
          </div>

          {/* Quick Metrics Grid */}
          <div className="grid grid-cols-2 md:grid-cols-4 gap-3">
            <div className="p-3 bg-slate-50 rounded-xl border border-slate-200">
              <div className="text-[11px] text-slate-500 font-medium">Declared Permissions</div>
              <div className="text-lg font-bold text-slate-900 font-mono mt-0.5">{analysisResult.permissions?.length || 0}</div>
            </div>

            <div className="p-3 bg-slate-50 rounded-xl border border-slate-200">
              <div className="text-[11px] text-slate-500 font-medium">Sensitive Dalvik APIs</div>
              <div className="text-lg font-bold text-slate-900 font-mono mt-0.5">{analysisResult.sensitive_apis?.length || 0}</div>
            </div>

            <div className="p-3 bg-slate-50 rounded-xl border border-slate-200">
              <div className="text-[11px] text-slate-500 font-medium">Suspicious Indicators</div>
              <div className="text-lg font-bold text-red-600 font-mono mt-0.5">{analysisResult.suspicious_indicators?.length || 0}</div>
            </div>

            <div className="p-3 bg-slate-50 rounded-xl border border-slate-200">
              <div className="text-[11px] text-slate-500 font-medium">MITRE Techniques</div>
              <div className="text-lg font-bold text-blue-600 font-mono mt-0.5">{analysisResult.mitre_techniques?.length || 0}</div>
            </div>
          </div>

          {/* Extracted Details Grid */}
          <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
            <div className="p-4 bg-slate-50 rounded-xl border border-slate-200 space-y-2">
              <div className="text-xs font-bold text-slate-800">Extracted Android Permissions</div>
              {analysisResult.permissions?.length > 0 ? (
                <div className="max-h-40 overflow-y-auto flex flex-wrap gap-1.5">
                  {analysisResult.permissions.map((perm, idx) => (
                    <span key={idx} className="text-[10px] font-mono px-2 py-0.5 rounded bg-white border border-slate-200 text-slate-700">
                      {perm.replace('android.permission.', '')}
                    </span>
                  ))}
                </div>
              ) : (
                <div className="text-xs text-slate-400">No permissions extracted.</div>
              )}
            </div>

            <div className="p-4 bg-slate-50 rounded-xl border border-slate-200 space-y-2">
              <div className="text-xs font-bold text-slate-800">Suspicious Indicators &amp; MITRE ATT&amp;CK</div>
              {analysisResult.suspicious_indicators?.length > 0 || analysisResult.mitre_techniques?.length > 0 ? (
                <div className="max-h-40 overflow-y-auto space-y-1 text-[11px] text-slate-700">
                  {analysisResult.mitre_techniques?.map((m, idx) => (
                    <div key={`m-${idx}`} className="font-mono text-blue-700 font-semibold">• {m}</div>
                  ))}
                  {analysisResult.suspicious_indicators?.map((ind, idx) => (
                    <div key={`i-${idx}`} className="text-slate-600">• {ind}</div>
                  ))}
                </div>
              ) : (
                <div className="text-xs text-slate-400">No suspicious indicators flagged.</div>
              )}
            </div>
          </div>

          {/* View deeper tabs navigation button */}
          <div className="flex items-center justify-end space-x-3 pt-2">
            <button
              type="button"
              onClick={() => onNavigateTab('behavior')}
              className="px-4 py-2 bg-slate-100 hover:bg-slate-200 text-slate-800 border border-slate-300 rounded-lg text-xs font-semibold flex items-center space-x-2 transition"
            >
              <Eye className="w-3.5 h-3.5 text-blue-600" />
              <span>Inspect Detailed Behavior Signals</span>
              <ArrowRight className="w-3.5 h-3.5" />
            </button>
          </div>
        </div>
      )}
    </div>
  );
}
