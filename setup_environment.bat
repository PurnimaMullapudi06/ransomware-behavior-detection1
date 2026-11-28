@echo off
title FedMalShield - System Setup & Dependency Installation
echo ===============================================================================
echo Project: Ransomware Behavior Detection and Classification via Federated
echo          Learning for Collaborative Threat Intelligence Sharing, Applied to
echo          Android Mobile Application Marketplaces
echo ===============================================================================

echo [1/5] Installing Python Dependencies from requirements.txt...
python -m pip install -r "%~dp0requirements.txt"

echo [2/5] Initializing Database & Seeding Baseline Threat Intelligence...
cd /d "%~dp0\backend"
python -c "import app; from app.database.init_db import init_database; init_database()"

echo [3/5] Generating Empirical Datasets for 5 Simulated Marketplace Clients...
python -c "import app; from datasets.dataset_generator import build_all_marketplace_datasets; build_all_marketplace_datasets()"

echo [4/5] Generating Sample Test APKs (Benign, Crypto, and Locker)...
python -c "import app; from datasets.generate_sample_apks import generate_all_sample_apks; generate_all_sample_apks()"

echo [5/5] Installing and Building React Frontend...
cd /d "%~dp0\frontend"
call npm install
call npm run build

echo ===============================================================================
echo SETUP COMPLETED SUCCESSFULLY!
echo Run 'run_full_system.bat' to launch both backend and frontend dashboard.
echo ===============================================================================
pause
