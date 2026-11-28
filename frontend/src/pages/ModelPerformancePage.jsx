import React, { useState, useEffect } from 'react';
import {
  BarChart3,
  TrendingUp,
  RefreshCw,
  Cpu,
  Layers,
  Award,
  Play,
  CheckCircle,
  Database,
  ArrowRight
} from 'lucide-react';
import {
  BarChart, Bar, XAxis, YAxis, CartesianGrid, Tooltip, Legend, ResponsiveContainer
} from 'recharts';
import { getModelPerformance, trainModels } from '../services/api';

const CLASS_LABELS = ['Benign', 'Ransomware', 'Other Malware', 'Suspicious'];

export default function ModelPerformancePage() {
  const [performance, setPerformance] = useState([]);
  const [selectedModelIdx, setSelectedModelIdx] = useState(0);
  const [loading, setLoading] = useState(false);
  const [training, setTraining] = useState(false);

  const fetchPerformance = async () => {
    setLoading(true);
    try {
      const data = await getModelPerformance();
      setPerformance(data);
    } catch {} finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    fetchPerformance();
  }, []);

  const handleRetrain = async () => {
    setTraining(true);
    try {
      await trainModels('baselines');
      await fetchPerformance();
    } catch (err) {
      alert(err.message || 'Error training baseline models.');
    } finally {
      setTraining(false);
    }
  };

  const chartData = performance.map((p) => ({
    name: p.algorithm.split(' ')[0],
    fullName: p.algorithm,
    type: p.model_type,
    accuracy: Math.round(p.accuracy * 1000) / 10,
    f1: Math.round(p.f1_score * 1000) / 10,
    recall: Math.round(p.recall * 1000) / 10,
    auc: Math.round((p.auc_roc || 0.95) * 1000) / 10
  }));

  const activeModel = performance[selectedModelIdx] || performance[0] || null;
  const cm = activeModel?.confusion_matrix || [];

  return (
    <div className="space-y-6">
      {/* Header */}
      <div className="flex flex-col md:flex-row md:items-center justify-between gap-4 bg-white border border-slate-200 p-6 rounded-2xl shadow-sm">
        <div>
          <h2 className="text-xl font-extrabold text-slate-900 flex items-center gap-2">
            <BarChart3 className="w-5 h-5 text-blue-600" />
            Model Benchmarking &amp; Multi-Class Evaluation
          </h2>
          <p className="text-xs text-slate-600 mt-1 max-w-3xl">
            Empirical comparison: Centralized Machine Learning vs. Isolated Local Client Classifiers vs. Federated Averaged Global Neural Networks and Behavioral Graph GCNs.
          </p>
        </div>

        <div className="flex items-center space-x-3 shrink-0">
          <button
            onClick={fetchPerformance}
            className="p-2.5 bg-slate-50 hover:bg-slate-100 border border-slate-300 rounded-xl text-xs font-medium text-slate-700 transition"
          >
            <RefreshCw className={`w-4 h-4 ${loading ? 'animate-spin text-blue-600' : ''}`} />
          </button>
          <button
            onClick={handleRetrain}
            disabled={training}
            className="px-4 py-2.5 bg-blue-600 hover:bg-blue-700 text-white rounded-xl text-xs font-bold flex items-center space-x-2 shadow-sm shadow-blue-600/20 transition"
          >
            <Play className={`w-4 h-4 ${training ? 'animate-spin' : ''}`} />
            <span>{training ? 'Retraining...' : 'Retrain Centralized Baselines'}</span>
          </button>
        </div>
      </div>

      {/* Comparative Metrics Table */}
      <div className="bg-white border border-slate-200 rounded-2xl overflow-hidden shadow-sm">
        <div className="p-4 border-b border-slate-200 flex items-center justify-between">
          <h3 className="text-sm font-bold text-slate-900 flex items-center gap-2">
            <Award className="w-4 h-4 text-blue-600" />
            Algorithm Performance Matrix (Identical Evaluation Methodology)
          </h3>
          <span className="text-[10px] text-slate-500 font-mono">Held-Out Global Test Dataset (N=600)</span>
        </div>

        <div className="overflow-x-auto">
          <table className="w-full text-left text-xs">
            <thead className="bg-slate-50 text-slate-600 uppercase font-mono text-[10px] border-b border-slate-200">
              <tr>
                <th className="py-3 px-4">Architecture / Paradigm</th>
                <th className="py-3 px-4">Algorithm</th>
                <th className="py-3 px-4">Data Partitioning</th>
                <th className="py-3 px-4">Accuracy</th>
                <th className="py-3 px-4">Precision</th>
                <th className="py-3 px-4">Recall</th>
                <th className="py-3 px-4">F1-Score</th>
                <th className="py-3 px-4">ROC-AUC</th>
                <th className="py-3 px-4">Action</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-200 font-mono">
              {performance.length > 0 ? (
                performance.map((p, idx) => (
                  <tr
                    key={idx}
                    className={`hover:bg-slate-50 transition ${selectedModelIdx === idx ? 'bg-blue-50/60' : ''}`}
                  >
                    <td className="py-3 px-4 font-bold text-blue-700 font-sans">
                      <span className={`px-2 py-0.5 rounded text-[10px] border ${
                        p.model_type.includes('Federated')
                          ? 'bg-blue-50 text-blue-700 border-blue-200'
                          : (p.model_type.includes('Centralized') ? 'bg-slate-100 text-slate-700 border-slate-200' : 'bg-purple-50 text-purple-700 border-purple-200')
                      }`}>
                        {p.model_type}
                      </span>
                    </td>
                    <td className="py-3 px-4 font-sans font-bold text-slate-900">{p.algorithm}</td>
                    <td className="py-3 px-4 text-slate-600 text-[11px] font-sans">{p.dataset_distribution}</td>
                    <td className="py-3 px-4 font-bold text-emerald-600">{Math.round(p.accuracy * 1000) / 10}%</td>
                    <td className="py-3 px-4 text-slate-700">{p.precision}</td>
                    <td className="py-3 px-4 text-slate-700">{p.recall}</td>
                    <td className="py-3 px-4 font-bold text-blue-700">{p.f1_score}</td>
                    <td className="py-3 px-4 text-blue-600 font-bold">{p.auc_roc ?? '—'}</td>
                    <td className="py-3 px-4 font-sans">
                      <button
                        onClick={() => setSelectedModelIdx(idx)}
                        className={`text-xs px-2.5 py-1 rounded font-semibold transition ${
                          selectedModelIdx === idx
                            ? 'bg-blue-600 text-white shadow-xs'
                            : 'bg-slate-100 text-slate-700 hover:bg-slate-200 hover:text-slate-900'
                        }`}
                      >
                        Inspect CM
                      </button>
                    </td>
                  </tr>
                ))
              ) : (
                <tr>
                  <td colSpan="9" className="py-8 text-center text-slate-500 font-sans">
                    {loading ? 'Loading model performance benchmarks...' : 'No model evaluation records found in the database.'}
                  </td>
                </tr>
              )}
            </tbody>
          </table>
        </div>
      </div>

      {/* Comparative Charts & Confusion Matrix */}
      <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
        {/* Comparative Bar Chart */}
        <div className="bg-white border border-slate-200 p-5 rounded-2xl shadow-sm">
          <h3 className="text-sm font-bold text-slate-900 flex items-center gap-2 mb-1">
            <BarChart3 className="w-4 h-4 text-blue-600" />
            Accuracy &amp; F1-Score Comparison
          </h3>
          <p className="text-xs text-slate-500 mb-4">Centralized vs Federated Global vs Local Models</p>

          <div className="h-64 w-full">
            {chartData.length > 0 ? (
              <ResponsiveContainer width="100%" height="100%">
                <BarChart data={chartData}>
                  <CartesianGrid strokeDasharray="3 3" stroke="#e2e8f0" />
                  <XAxis dataKey="name" stroke="#64748b" tick={{ fontSize: 10, fill: '#475569' }} />
                  <YAxis stroke="#64748b" domain={[70, 100]} tick={{ fontSize: 10, fill: '#475569' }} unit="%" />
                  <Tooltip contentStyle={{ backgroundColor: '#ffffff', borderColor: '#cbd5e1', borderRadius: '10px', fontSize: '11px', color: '#0f172a', boxShadow: '0 4px 12px rgba(15, 23, 42, 0.08)' }} />
                  <Legend wrapperStyle={{ fontSize: '11px', color: '#334155' }} />
                  <Bar dataKey="accuracy" name="Accuracy (%)" fill="#2563eb" radius={[4, 4, 0, 0]} />
                  <Bar dataKey="f1" name="F1-Score (%)" fill="#0284c7" radius={[4, 4, 0, 0]} />
                </BarChart>
              </ResponsiveContainer>
            ) : (
              <div className="h-full flex items-center justify-center text-xs text-slate-500 border border-dashed border-slate-200 rounded-xl">
                No model benchmark data available.
              </div>
            )}
          </div>
        </div>

        {/* Interactive Confusion Matrix Visualizer */}
        <div className="bg-white border border-slate-200 p-5 rounded-2xl shadow-sm flex flex-col justify-between">
          {activeModel ? (
            <>
              <div>
                <div className="flex items-center justify-between gap-2">
                  <h3 className="text-sm font-bold text-slate-900 flex items-center gap-2">
                    <Layers className="w-4 h-4 text-blue-600" />
                    Confusion Matrix Heatmap: {activeModel.algorithm}
                  </h3>
                  <span className="text-[10px] font-mono text-blue-700 bg-blue-50 border border-blue-200 px-2 py-0.5 rounded font-bold shrink-0">{activeModel.model_type}</span>
                </div>
                <p className="text-xs text-slate-500 mt-0.5">True Class (Rows) vs. Predicted Class (Columns)</p>
              </div>

              {/* Matrix Grid */}
              <div className="my-4">
                <div className="grid grid-cols-5 gap-1.5 text-center text-xs font-mono">
                  <div className="p-2 font-bold text-slate-500 text-[10px]">Actual \ Pred</div>
                  {CLASS_LABELS.map((cls, i) => (
                    <div key={i} className="p-2 font-bold text-slate-700 text-[10px] truncate" title={cls}>
                      {cls}
                    </div>
                  ))}

                  {cm.map((row, rowIdx) => (
                    <React.Fragment key={rowIdx}>
                      <div className="p-2 font-bold text-slate-700 text-[10px] flex items-center justify-end text-right">
                        {CLASS_LABELS[rowIdx]}
                      </div>
                      {row.map((cellVal, colIdx) => {
                        const isDiagonal = rowIdx === colIdx;
                        return (
                          <div
                            key={colIdx}
                            className={`p-3 rounded-lg font-bold flex flex-col items-center justify-center transition ${
                              isDiagonal
                                ? 'bg-blue-50 border border-blue-300 text-blue-800 shadow-xs'
                                : (cellVal > 15 ? 'bg-red-50 text-red-700 border border-red-200' : 'bg-slate-50 text-slate-600 border border-slate-200')
                            }`}
                          >
                            <span className="text-sm">{cellVal}</span>
                          </div>
                        );
                      })}
                    </React.Fragment>
                  ))}
                </div>
              </div>

              <div className="text-[11px] text-slate-500 pt-2 border-t border-slate-200 flex justify-between">
                <span>High diagonal density demonstrates high recall and specificity.</span>
                <span className="font-mono text-blue-700 font-bold">AUC-ROC: {activeModel.auc_roc ?? '—'}</span>
              </div>
            </>
          ) : (
            <div className="h-64 flex items-center justify-center text-xs text-slate-500">
              Select or train a model to inspect its confusion matrix.
            </div>
          )}
        </div>
      </div>
    </div>
  );
}
