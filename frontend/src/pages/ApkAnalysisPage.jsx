import React, { useState } from 'react';
import {
  UploadCloud,
  FileCheck,
  ShieldAlert,
  ShieldCheck,
  AlertTriangle,
  Play,
  ArrowRight,
  FileText,
  Download,
  CheckCircle,
  Clock,
  Eye,
  Code
} from 'lucide-react';
import { uploadApk, analyzeApk, getReportDownloadUrl } from '../services/api';

export default function ApkAnalysisPage({ onNavigateTab, onSelectApkResult }) {
  const [file, setFile] = useState(null);
  const [isUploading, setIsUploading] = useState(false);
  const [isAnalyzing, setIsAnalyzing] = useState(false);
  const [simulateDynamic, setSimulateDynamic] = useState(true);
  const [currentStep, setCurrentStep] = useState(0); // 0: Idle, 1: Uploaded, 2: Parsing, 3: Completed
  const [analysisResult, setAnalysisResult] = useState(null);
  const [error, setError] = useState(null);

  const handleFileDrop = (e) => {
    e.preventDefault();
    if (e.dataTransfer.files && e.dataTransfer.files[0]) {
      const f = e.dataTransfer.files[0];
      if (f.name.endsWith('.apk') || f.name.endsWith('.zip')) {
        setFile(f);
        setError(null);
      } else {
        setError('Please upload a valid Android APK file (.apk or .zip archive).');
      }
    }
  };

  const handleFileSelect = (e) => {
    if (e.target.files && e.target.files[0]) {
      setFile(e.target.files[0]);
      setError(null);
    }
  };

  const handleUploadAndAnalyze = async () => {
    if (!file) return;
    setIsUploading(true);
    setError(null);
    setCurrentStep(1);

    try {
      // 1. Upload APK
      const uploadRes = await uploadApk(file);
      setIsUploading(false);
      setIsAnalyzing(true);
      setCurrentStep(2);

      // 2. Run Comprehensive Analysis
      const analysisRes = await analyzeApk(uploadRes.id, simulateDynamic);
      setAnalysisResult(analysisRes);
      setCurrentStep(3);
      if (onSelectApkResult) {
        onSelectApkResult(analysisRes);
      }
    } catch (err) {
      setError(err.message || 'Analysis encountered an error during parsing.');
      setCurrentStep(0);
    } finally {
      setIsUploading(false);
      setIsAnalyzing(false);
    }
  };

  const handleSimulateSample = async (sampleType) => {
    setError(null);
    setIsAnalyzing(true);
    setCurrentStep(2);

    let sampleFilename = 'Android_WannaLocker_Payload.apk';
    if (sampleType === 'calculator') sampleFilename = 'ScientificCalculator_v2.4.apk';
    if (sampleType === 'police') sampleFilename = 'FederalPenalty_Locker.apk';

    try {
      // Create a virtual file blob matching sample
      const blob = new Blob(["PK\x03\x04AndroidManifest.xmlclasses.dex"], { type: "application/vnd.android.package-archive" });
      const sampleFile = new File([blob], sampleFilename, { type: "application/vnd.android.package-archive" });
      setFile(sampleFile);

      const uploadRes = await uploadApk(sampleFile);
      const analysisRes = await analyzeApk(uploadRes.id, simulateDynamic);
      setAnalysisResult(analysisRes);
      setCurrentStep(3);
      if (onSelectApkResult) {
        onSelectApkResult(analysisRes);
      }
    } catch (err) {
      setError(err.message || 'Error executing sample analysis.');
    } finally {
      setIsAnalyzing(false);
    }
  };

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
          <span>Fast-Test Sample Pre-Loads (One-Click Demonstrations):</span>
          <span className="text-[10px] text-blue-700 bg-blue-50 border border-blue-200 px-2 py-0.5 rounded font-mono font-semibold">Isolated Safe Emulation</span>
        </div>
        <div className="grid grid-cols-1 md:grid-cols-3 gap-3">
          <button
            onClick={() => handleSimulateSample('wannalocker')}
            disabled={isAnalyzing}
            className="p-3 bg-red-50/70 hover:bg-red-50 border border-red-200 rounded-xl text-left transition flex items-start space-x-3 group"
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
            onClick={() => handleSimulateSample('police')}
            disabled={isAnalyzing}
            className="p-3 bg-amber-50/70 hover:bg-amber-50 border border-amber-200 rounded-xl text-left transition flex items-start space-x-3 group"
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
            onClick={() => handleSimulateSample('calculator')}
            disabled={isAnalyzing}
            className="p-3 bg-emerald-50/70 hover:bg-emerald-50 border border-emerald-200 rounded-xl text-left transition flex items-start space-x-3 group"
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
            <input type="file" accept=".apk,.zip" onChange={handleFileSelect} className="hidden" />
          </label>
        </div>

        {file && (
          <div className="p-3 bg-blue-50 border border-blue-200 rounded-xl flex items-center space-x-3 text-xs text-slate-800">
            <FileCheck className="w-4 h-4 text-blue-600" />
            <span className="font-mono font-semibold text-slate-900">{file.name}</span>
            <span className="text-slate-500">({Math.round(file.size / 1024)} KB)</span>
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

        {error && (
          <div className="p-3 bg-red-50 border border-red-200 rounded-lg text-red-700 text-xs">
            {error}
          </div>
        )}

        <button
          onClick={handleUploadAndAnalyze}
          disabled={!file || isUploading || isAnalyzing}
          className="px-6 py-2.5 bg-blue-600 hover:bg-blue-700 disabled:opacity-50 text-white font-semibold text-xs rounded-xl shadow-sm shadow-blue-600/20 flex items-center space-x-2 transition"
        >
          <Play className="w-4 h-4" />
          <span>{isUploading ? 'Uploading Package...' : isAnalyzing ? 'Executing Disassembly & Telemetry...' : 'Start Forensic Analysis'}</span>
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
                </div>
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
                href={getReportDownloadUrl(analysisResult.id || 1)}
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

          {/* View deeper tabs navigation button */}
          <div className="flex items-center justify-end space-x-3 pt-2">
            <button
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
