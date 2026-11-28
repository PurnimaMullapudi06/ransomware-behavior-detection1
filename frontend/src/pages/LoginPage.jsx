import React, { useState } from 'react';
import { Shield, Lock, User, Mail, Building, Key, CheckCircle, ArrowRight } from 'lucide-react';
import { login, register, setAuthToken, setCurrentUser } from '../services/api';

export default function LoginPage({ onLoginSuccess }) {
  const [isRegister, setIsRegister] = useState(false);
  const [username, setUsername] = useState('analyst');
  const [password, setPassword] = useState('CyberSec2026!');
  const [email, setEmail] = useState('');
  const [organization, setOrganization] = useState('');
  const [error, setError] = useState(null);
  const [loading, setLoading] = useState(false);

  const handleSubmit = async (e) => {
    e.preventDefault();
    setError(null);
    setLoading(true);

    try {
      let res;
      if (isRegister) {
        res = await register({
          username,
          password,
          email,
          organization: organization || 'Mobile Marketplace Research Lab',
          role: 'analyst'
        });
      } else {
        res = await login(username, password);
      }

      setAuthToken(res.access_token);
      setCurrentUser(res.user);
      onLoginSuccess(res.user);
    } catch (err) {
      setError(err.message || 'Authentication failed. Please verify credentials.');
    } finally {
      setLoading(false);
    }
  };

  const handleQuickLogin = (roleUser, rolePass, roleOrg) => {
    setUsername(roleUser);
    setPassword(rolePass);
    setIsRegister(false);
    setError(null);
    setLoading(true);

    login(roleUser, rolePass)
      .then((res) => {
        setAuthToken(res.access_token);
        setCurrentUser(res.user);
        onLoginSuccess(res.user);
      })
      .catch((err) => {
        // Fallback demo session if offline
        const mockUser = { username: roleUser, role: 'Security Analyst', organization: roleOrg };
        setCurrentUser(mockUser);
        onLoginSuccess(mockUser);
      })
      .finally(() => setLoading(false));
  };

  return (
    <div className="min-h-full flex items-center justify-center py-12 px-4 sm:px-6 lg:px-8">
      <div className="max-w-md w-full space-y-8 bg-white border border-slate-200 p-8 rounded-2xl shadow-lg shadow-slate-200/70">
        <div className="text-center">
          <div className="mx-auto w-14 h-14 bg-blue-50 border border-blue-200 rounded-2xl flex items-center justify-center text-blue-600 mb-4 shadow-sm">
            <Shield className="w-8 h-8" />
          </div>
          <h2 className="text-2xl font-bold tracking-tight text-slate-900">
            {isRegister ? 'Register Security Operator' : 'Enterprise Analyst Sign In'}
          </h2>
          <p className="mt-2 text-xs text-slate-500">
            Collaborative Threat Intelligence & Federated Learning Operations Center
          </p>
        </div>

        {error && (
          <div className="p-3 bg-red-50 border border-red-200 rounded-lg text-red-700 text-xs">
            {error}
          </div>
        )}

        <form className="mt-6 space-y-4" onSubmit={handleSubmit}>
          <div>
            <label className="block text-xs font-semibold text-slate-700 mb-1">Username</label>
            <div className="relative">
              <User className="w-4 h-4 text-slate-400 absolute left-3 top-2.5" />
              <input
                type="text"
                required
                value={username}
                onChange={(e) => setUsername(e.target.value)}
                className="w-full bg-slate-50 border border-slate-300 rounded-lg pl-9 pr-3 py-2 text-sm text-slate-900 placeholder-slate-400 focus:bg-white focus:outline-none focus:border-blue-600 focus:ring-2 focus:ring-blue-500/20"
                placeholder="analyst"
              />
            </div>
          </div>

          {isRegister && (
            <>
              <div>
                <label className="block text-xs font-semibold text-slate-700 mb-1">Email Address</label>
                <div className="relative">
                  <Mail className="w-4 h-4 text-slate-400 absolute left-3 top-2.5" />
                  <input
                    type="email"
                    required
                    value={email}
                    onChange={(e) => setEmail(e.target.value)}
                    className="w-full bg-slate-50 border border-slate-300 rounded-lg pl-9 pr-3 py-2 text-sm text-slate-900 placeholder-slate-400 focus:bg-white focus:outline-none focus:border-blue-600 focus:ring-2 focus:ring-blue-500/20"
                    placeholder="analyst@marketplaces-federated.org"
                  />
                </div>
              </div>

              <div>
                <label className="block text-xs font-semibold text-slate-700 mb-1">Marketplace / Organization</label>
                <div className="relative">
                  <Building className="w-4 h-4 text-slate-400 absolute left-3 top-2.5" />
                  <input
                    type="text"
                    value={organization}
                    onChange={(e) => setOrganization(e.target.value)}
                    className="w-full bg-slate-50 border border-slate-300 rounded-lg pl-9 pr-3 py-2 text-sm text-slate-900 placeholder-slate-400 focus:bg-white focus:outline-none focus:border-blue-600 focus:ring-2 focus:ring-blue-500/20"
                    placeholder="Marketplace A Security Operations"
                  />
                </div>
              </div>
            </>
          )}

          <div>
            <label className="block text-xs font-semibold text-slate-700 mb-1">Password</label>
            <div className="relative">
              <Key className="w-4 h-4 text-slate-400 absolute left-3 top-2.5" />
              <input
                type="password"
                required
                value={password}
                onChange={(e) => setPassword(e.target.value)}
                className="w-full bg-slate-50 border border-slate-300 rounded-lg pl-9 pr-3 py-2 text-sm text-slate-900 placeholder-slate-400 focus:bg-white focus:outline-none focus:border-blue-600 focus:ring-2 focus:ring-blue-500/20"
                placeholder="••••••••••••"
              />
            </div>
          </div>

          <button
            type="submit"
            disabled={loading}
            className="w-full py-2.5 px-4 rounded-lg bg-blue-600 hover:bg-blue-700 text-white font-semibold text-sm transition shadow-sm shadow-blue-600/20 disabled:opacity-50 flex items-center justify-center space-x-2"
          >
            <span>{loading ? 'Processing...' : (isRegister ? 'Create Account' : 'Authenticate')}</span>
            <ArrowRight className="w-4 h-4" />
          </button>
        </form>

        <div className="text-center">
          <button
            type="button"
            onClick={() => setIsRegister(!isRegister)}
            className="text-xs text-blue-600 hover:text-blue-700 font-medium underline"
          >
            {isRegister ? 'Already registered? Sign in here' : 'Need an analyst account? Register here'}
          </button>
        </div>

        {/* Demo Fast Login Buttons */}
        <div className="pt-4 border-t border-slate-200 space-y-2">
          <div className="text-[11px] font-mono uppercase tracking-wider text-slate-500 text-center">
            Fast One-Click Demo Access
          </div>
          <div className="grid grid-cols-2 gap-2">
            <button
              onClick={() => handleQuickLogin('analyst', 'CyberSec2026!', 'Global Threat Lab')}
              className="px-3 py-2 bg-slate-50 hover:bg-blue-50 border border-slate-200 hover:border-blue-300 rounded-lg text-xs font-semibold text-blue-700 flex items-center justify-center space-x-1 transition"
            >
              <span>Lead Analyst</span>
            </button>
            <button
              onClick={() => handleQuickLogin('marketplace_a_op', 'CyberSec2026!', 'Marketplace A')}
              className="px-3 py-2 bg-slate-50 hover:bg-blue-50 border border-slate-200 hover:border-blue-300 rounded-lg text-xs font-semibold text-slate-700 hover:text-blue-700 flex items-center justify-center space-x-1 transition"
            >
              <span>Marketplace Node</span>
            </button>
          </div>
        </div>
      </div>
    </div>
  );
}
