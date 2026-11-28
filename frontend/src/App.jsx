import React, { useState } from 'react';
import DashboardLayout from './layouts/DashboardLayout';
import LoginPage from './pages/LoginPage';
import DashboardOverviewPage from './pages/DashboardOverviewPage';
import ApkAnalysisPage from './pages/ApkAnalysisPage';
import BehaviorAnalysisPage from './pages/BehaviorAnalysisPage';
import RansomwareClassificationPage from './pages/RansomwareClassificationPage';
import FederatedLearningPage from './pages/FederatedLearningPage';
import ThreatIntelligencePage from './pages/ThreatIntelligencePage';
import ModelPerformancePage from './pages/ModelPerformancePage';
import ReportsPage from './pages/ReportsPage';
import SettingsPage from './pages/SettingsPage';
import SimulationPage from './pages/SimulationPage';
import { getCurrentUser } from './services/api';

export default function App() {
  const [currentUser, setCurrentUser] = useState(getCurrentUser());
  const [currentTab, setCurrentTab] = useState(currentUser ? 'dashboard' : 'auth');
  const [selectedApk, setSelectedApk] = useState(null);

  const handleLoginSuccess = (user) => {
    setCurrentUser(user);
    setCurrentTab('dashboard');
  };

  const handleSelectApkResult = (apkData) => {
    setSelectedApk(apkData);
  };

  return (
    <DashboardLayout currentTab={currentTab} setCurrentTab={setCurrentTab}>
      {currentTab === 'auth' && (
        <LoginPage onLoginSuccess={handleLoginSuccess} />
      )}
      {currentTab === 'dashboard' && (
        <DashboardOverviewPage onNavigateTab={setCurrentTab} />
      )}
      {currentTab === 'apk-analysis' && (
        <ApkAnalysisPage onNavigateTab={setCurrentTab} onSelectApkResult={handleSelectApkResult} />
      )}
      {currentTab === 'behavior' && (
        <BehaviorAnalysisPage selectedApk={selectedApk} />
      )}
      {currentTab === 'ransomware' && (
        <RansomwareClassificationPage selectedApk={selectedApk} />
      )}
      {currentTab === 'federated' && (
        <FederatedLearningPage />
      )}
      {currentTab === 'threat-intelligence' && (
        <ThreatIntelligencePage />
      )}
      {currentTab === 'models' && (
        <ModelPerformancePage />
      )}
      {currentTab === 'reports' && (
        <ReportsPage />
      )}
      {currentTab === 'settings' && (
        <SettingsPage />
      )}
      {currentTab === 'simulation' && (
        <SimulationPage />
      )}
    </DashboardLayout>
  );
}
