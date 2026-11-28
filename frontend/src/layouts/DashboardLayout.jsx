import React, { useState, useEffect } from 'react';
import {
  LayoutDashboard,
  ShieldAlert,
  Activity,
  Cpu,
  Network,
  Share2,
  BarChart3,
  FileText,
  Settings,
  Lock,
  LogOut,
  Shield,
  Layers,
  Radio,
  ExternalLink,
  Menu,
  X,
  FlaskConical
} from 'lucide-react';
import { getSystemHealth, removeAuthToken, getCurrentUser } from '../services/api';

const navItems = [
  { id: 'dashboard', label: 'Overview Dashboard', icon: LayoutDashboard },
  { id: 'apk-analysis', label: 'Android APK Analysis', icon: ShieldAlert },
  { id: 'behavior', label: 'Behavior Analysis', icon: Activity },
  { id: 'ransomware', label: 'Ransomware Classification', icon: Cpu },
  { id: 'federated', label: 'Federated Learning', icon: Network, badge: 'FedAvg' },
  { id: 'threat-intelligence', label: 'Threat Intelligence', icon: Share2, badge: 'P2P' },
  { id: 'models', label: 'Model Performance', icon: BarChart3 },
  { id: 'reports', label: 'Forensic Reports', icon: FileText },
  { id: 'simulation', label: 'Ransomware Simulation', icon: FlaskConical, badge: 'Lab' },
  { id: 'settings', label: 'System Settings', icon: Settings },
  { id: 'auth', label: 'Authentication', icon: Lock }
];

export default function DashboardLayout({ currentTab, setCurrentTab, children }) {
  const [health, setHealth] = useState(null);
  const [mobileMenuOpen, setMobileMenuOpen] = useState(false);
  const user = getCurrentUser();

  useEffect(() => {
    getSystemHealth()
      .then(setHealth)
      .catch(() => setHealth({ status: 'offline', participating_marketplaces: 0, active_global_model: null }));

    const interval = setInterval(() => {
      getSystemHealth()
        .then(setHealth)
        .catch(() => setHealth({ status: 'offline', participating_marketplaces: 0, active_global_model: null }));
    }, 15000);
    return () => clearInterval(interval);
  }, []);

  const handleLogout = () => {
    removeAuthToken();
    localStorage.removeItem('fedmal_user');
    setCurrentTab('auth');
    setMobileMenuOpen(false);
  };

  const handleNavClick = (tabId) => {
    setCurrentTab(tabId);
    setMobileMenuOpen(false);
  };

  return (
    <div className="flex h-screen bg-slate-50 text-slate-900 overflow-hidden font-sans">
      {/* Mobile Sidebar Backdrop */}
      {mobileMenuOpen && (
        <div
          className="fixed inset-0 z-30 bg-slate-900/30 backdrop-blur-xs lg:hidden"
          onClick={() => setMobileMenuOpen(false)}
        />
      )}

      {/* Sidebar Navigation */}
      <aside
        className={`fixed inset-y-0 left-0 z-40 w-64 bg-white border-r border-slate-200 flex flex-col justify-between shrink-0 shadow-sm transition-transform duration-200 ease-in-out lg:static lg:translate-x-0 ${
          mobileMenuOpen ? 'translate-x-0' : '-translate-x-full'
        }`}
      >
        <div className="overflow-y-auto">
          {/* Logo Brand Header */}
          <div className="p-5 border-b border-slate-200 flex items-center justify-between">
            <div className="flex items-center space-x-3">
              <div className="p-2.5 bg-gradient-to-tr from-blue-600 to-sky-500 rounded-xl shadow-md shadow-blue-600/20 text-white">
                <Shield className="w-6 h-6" />
              </div>
              <div>
                <div className="font-extrabold text-lg tracking-wide text-slate-900 flex items-center gap-1">
                  FedMal<span className="text-blue-600">Shield</span>
                </div>
                <div className="text-[10px] text-slate-500 font-semibold tracking-tight uppercase">
                  Android Ransomware FL
                </div>
              </div>
            </div>
            <button
              onClick={() => setMobileMenuOpen(false)}
              className="p-1.5 text-slate-500 hover:text-slate-900 hover:bg-slate-100 rounded-lg lg:hidden"
              aria-label="Close Navigation"
            >
              <X className="w-4 h-4" />
            </button>
          </div>

          {/* Navigation Links */}
          <nav className="p-3 space-y-1">
            {navItems.map((item) => {
              const Icon = item.icon;
              const isActive = currentTab === item.id;
              return (
                <button
                  key={item.id}
                  onClick={() => handleNavClick(item.id)}
                  className={`w-full flex items-center justify-between px-3 py-2.5 rounded-lg text-xs font-medium transition-all ${
                    isActive
                      ? 'bg-blue-50 text-blue-700 border border-blue-200/80 shadow-sm font-semibold'
                      : 'text-slate-600 hover:text-slate-900 hover:bg-slate-100 border border-transparent'
                  }`}
                >
                  <div className="flex items-center space-x-3">
                    <Icon className={`w-4 h-4 ${isActive ? 'text-blue-600' : 'text-slate-500'}`} />
                    <span>{item.label}</span>
                  </div>
                  {item.badge && (
                    <span
                      className={`text-[9px] px-1.5 py-0.5 rounded font-mono font-bold uppercase ${
                        isActive
                          ? 'bg-blue-600 text-white'
                          : 'bg-blue-50 text-blue-700 border border-blue-200'
                      }`}
                    >
                      {item.badge}
                    </span>
                  )}
                </button>
              );
            })}
          </nav>
        </div>

        {/* Sidebar Footer / Privacy Assurance */}
        <div className="p-4 border-t border-slate-200 space-y-3 bg-white">
          <div className="bg-blue-50/70 p-3 rounded-xl border border-blue-200/70">
            <div className="flex items-center space-x-2 text-blue-700 text-xs font-semibold">
              <Radio className="w-3.5 h-3.5 animate-pulse text-blue-600" />
              <span>Privacy Verified</span>
            </div>
            <p className="text-[10px] text-slate-600 mt-1 leading-relaxed">
              Zero raw APKs shared. Only model parameter updates and verified IOCs exchanged.
            </p>
          </div>

          <div className="flex items-center justify-between pt-1">
            <div className="flex items-center space-x-2">
              <div className="w-8 h-8 rounded-full bg-blue-100 border border-blue-200 flex items-center justify-center font-bold text-xs text-blue-700">
                {(user?.username || 'G').charAt(0).toUpperCase()}
              </div>
              <div className="text-left">
                <div className="text-xs font-semibold text-slate-900 leading-tight">{user?.username || 'Guest'}</div>
                <div className="text-[10px] text-slate-500">{user?.role || 'Not Signed In'}</div>
              </div>
            </div>
            <button
              onClick={handleLogout}
              title="Sign Out"
              className="p-1.5 text-slate-500 hover:text-red-600 hover:bg-red-50 rounded-lg transition"
            >
              <LogOut className="w-4 h-4" />
            </button>
          </div>
        </div>
      </aside>

      {/* Main Content Area */}
      <div className="flex-1 flex flex-col min-w-0 overflow-hidden">
        {/* Top Header Bar */}
        <header className="h-16 bg-white border-b border-slate-200 px-4 sm:px-6 flex items-center justify-between shrink-0 shadow-sm">
          <div className="flex items-center space-x-3 min-w-0">
            <button
              onClick={() => setMobileMenuOpen(true)}
              className="p-2 text-slate-600 hover:text-slate-900 hover:bg-slate-100 rounded-lg lg:hidden"
              aria-label="Open Navigation"
            >
              <Menu className="w-5 h-5" />
            </button>
            <h1 className="text-sm font-semibold text-slate-900 truncate max-w-xl">
              Ransomware Behavior Detection &amp; Classification via Federated Learning for Collaborative Threat Intelligence Sharing
            </h1>
          </div>

          <div className="flex items-center space-x-4 shrink-0">
            {/* System Status Badges */}
            <div className="hidden md:flex items-center space-x-2">
              <span className="flex items-center gap-1.5 text-xs px-2.5 py-1 rounded-lg bg-slate-50 border border-slate-200 text-slate-700">
                <span className={`w-2 h-2 rounded-full ${health?.status === 'online' ? 'bg-emerald-500 animate-pulse' : 'bg-slate-400'}`}></span>
                <span className="font-mono text-slate-900 font-bold">{health ? health.participating_marketplaces : '—'} Marketplaces</span>
              </span>

              <span className="text-xs px-2.5 py-1 rounded-lg bg-slate-50 border border-slate-200 text-slate-700 font-mono">
                Model: <span className="text-blue-600 font-semibold">{health?.active_global_model || 'Unavailable'}</span>
              </span>

              <span className="text-xs px-2.5 py-1 rounded-lg bg-slate-50 border border-slate-200 text-slate-700">
                Status:{' '}
                <span className={`font-semibold ${health?.status === 'online' ? 'text-emerald-600' : (health?.status === 'offline' ? 'text-red-600' : 'text-amber-600')}`}>
                  {health?.status || 'Connecting...'}
                </span>
              </span>
            </div>
          </div>
        </header>

        {/* Viewport Content */}
        <main className="flex-1 overflow-y-auto p-4 sm:p-6 bg-slate-50">
          <div className="max-w-[1600px] mx-auto">
            {children}
          </div>
        </main>
      </div>
    </div>
  );
}
