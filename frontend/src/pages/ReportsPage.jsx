import React, { useState, useEffect } from 'react';
import {
  FileText,
  Download,
  ShieldAlert,
  ShieldCheck,
  AlertTriangle,
  RefreshCw,
  Clock,
  Eye,
  FileCheck
} from 'lucide-react';
import { getReportsList, getReportDownloadUrl } from '../services/api';

export default function ReportsPage() {
  const [reports, setReports] = useState([]);
  const [loading, setLoading] = useState(false);
  const [previewReport, setPreviewReport] = useState(null);

  const fetchReports = async () => {
    setLoading(true);
    try {
      const data = await getReportsList();
      setReports(data);
    } catch {} finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    fetchReports();
  }, []);

  return (
    <div className="space-y-6">
      {/* Header */}
      <div className="flex flex-col md:flex-row md:items-center justify-between gap-4 bg-white border border-slate-200 p-6 rounded-2xl shadow-sm">
        <div>
          <h2 className="text-xl font-extrabold text-slate-900 flex items-center gap-2">
            <FileText className="w-5 h-5 text-blue-600" />
            Forensic &amp; Threat Analysis PDF Reports
          </h2>
          <p className="text-xs text-slate-600 mt-1 max-w-2xl">
            Downloadable executive and technical reports generated via ReportLab containing disassembler manifests, behavioral signatures, and federated model provenance.
          </p>
        </div>

        <button
          onClick={fetchReports}
          className="p-2.5 bg-slate-50 hover:bg-slate-100 border border-slate-300 rounded-xl text-xs font-medium text-slate-700 transition shrink-0"
        >
          <RefreshCw className={`w-4 h-4 ${loading ? 'animate-spin text-blue-600' : ''}`} />
        </button>
      </div>

      {/* Reports List */}
      <div className="bg-white border border-slate-200 rounded-2xl overflow-hidden shadow-sm">
        <div className="overflow-x-auto">
          <table className="w-full text-left text-xs">
            <thead className="bg-slate-50 text-slate-600 uppercase font-mono text-[10px] border-b border-slate-200">
              <tr>
                <th className="py-3 px-4">Report Identifier</th>
                <th className="py-3 px-4">Document Title</th>
                <th className="py-3 px-4">Verdict</th>
                <th className="py-3 px-4">Risk Score</th>
                <th className="py-3 px-4">Generated Timestamp</th>
                <th className="py-3 px-4 text-right">Actions</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-200 font-mono">
              {reports.length > 0 ? (
                reports.map((r) => (
                  <tr key={r.id} className="hover:bg-slate-50 transition text-slate-700">
                    <td className="py-3.5 px-4 font-bold text-blue-600">{r.report_uuid}</td>
                    <td className="py-3.5 px-4 font-sans font-semibold text-slate-900">{r.title}</td>
                    <td className="py-3.5 px-4 font-sans">
                      <span className={`px-2 py-0.5 rounded text-[10px] font-bold border ${
                        r.classification === 'Ransomware'
                          ? 'bg-red-50 text-red-700 border-red-200'
                          : (r.classification === 'Benign' ? 'bg-emerald-50 text-emerald-700 border-emerald-200' : 'bg-amber-50 text-amber-700 border-amber-200')
                      }`}>
                        {r.classification}
                      </span>
                    </td>
                    <td className="py-3.5 px-4 font-bold" style={{
                      color: r.risk_score >= 70 ? '#dc2626' : (r.risk_score >= 40 ? '#d97706' : '#059669')
                    }}>
                      {r.risk_score} / 100
                    </td>
                    <td className="py-3.5 px-4 text-slate-500">
                      {new Date(r.created_at).toLocaleString()}
                    </td>
                    <td className="py-3.5 px-4 text-right space-x-2 font-sans">
                      <a
                        href={getReportDownloadUrl(r.id)}
                        target="_blank"
                        rel="noreferrer"
                        className="inline-flex items-center space-x-1.5 px-3 py-1.5 bg-blue-600 hover:bg-blue-700 text-white rounded-lg text-xs font-semibold shadow-xs transition"
                      >
                        <Download className="w-3.5 h-3.5" />
                        <span>Download PDF</span>
                      </a>
                    </td>
                  </tr>
                ))
              ) : (
                <tr>
                  <td colSpan="6" className="py-8 text-center text-slate-500 font-sans">
                    No reports generated yet. Upload an Android APK in the APK Analysis tab to produce forensic PDF reports.
                  </td>
                </tr>
              )}
            </tbody>
          </table>
        </div>
      </div>
    </div>
  );
}
