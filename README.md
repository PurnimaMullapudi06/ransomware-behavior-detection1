# Ransomware Behavior Detection and Classification via Federated Learning for Collaborative Threat Intelligence Sharing, Applied to Android Mobile Application Marketplaces

[![Python 3.10+](https://img.shields.io/badge/Python-3.10%2B-blue.svg)](https://www.python.org/)
[![FastAPI](https://img.shields.io/badge/FastAPI-0.115%2B-009688.svg)](https://fastapi.tiangolo.com/)
[![Flower FL](https://img.shields.io/badge/Flower-FL%201.43-ff69b4.svg)](https://flower.ai/)
[![PyTorch](https://img.shields.io/badge/PyTorch-2.15%2B-ee4c2c.svg)](https://pytorch.org/)
[![React 18](https://img.shields.io/badge/React-18.3-61dafb.svg)](https://react.dev/)
[![Tailwind CSS](https://img.shields.io/badge/TailwindCSS-3.4-38bdf8.svg)](https://tailwindcss.com/)

---

## 1. Project Overview

Mobile ransomware represents one of the most destructive threats facing Android ecosystems, locking user interfaces or encrypting private files on external storage and demanding cryptocurrency ransoms. Centralized detection models require mobile app marketplaces and security vendors to pool private application datasets into a central repository, raising severe data privacy, intellectual property, and regulatory compliance concerns.

**FedMalShield** implements a privacy-preserving collaborative threat intelligence and detection architecture:
1. **Decentralized Marketplace Training**: Simulates five distinct Android application marketplaces (**Marketplace A, B, C, D, E**), each maintaining private, localized application telemetry.
2. **Federated Learning via Flower**: Implements **Federated Averaging (FedAvg)** using PyTorch and Flower. Client marketplaces locally train multi-layer neural classifiers and transmit model parameter updates to the federated server. **Raw APK files and local user datasets are never transmitted across organizational boundaries.**
3. **Multi-Factor Behavioral Analysis**: Evaluates AndroidManifest.xml permissions, Dalvik DEX sensitive API invocations, dynamic execution telemetry (Shannon byte entropy, file modification burst velocity, system call traces), and netflow C2 beacons.
4. **Collaborative Threat Intelligence Sharing**: Provides a privacy-sanitized peer-to-peer distribution protocol for verified Indicators of Compromise (IOCs) and behavioral sequences.
5. **Multi-Class Classification**: Distinguishes **Benign**, **Ransomware** (Crypto and Locker variants), **Other Malware** (Trojans, Bankers, Spyware), and **Suspicious** applications.
6. **Executive & Forensic Reports**: Automatically generates downloadable PDF forensic reports using ReportLab with MITRE ATT&CK for Mobile matrix mapping.

---

## 2. Technology Stack

- **Frontend**: React 18, Vite, JavaScript, Tailwind CSS, Recharts, Lucide React.
- **Backend API**: Python 3.14 / 3.11+, FastAPI, Uvicorn, SQLAlchemy ORM, SQLite.
- **Machine Learning**: PyTorch, Scikit-learn (Random Forest, Extra Trees, Decision Tree, Support Vector Machine), Pandas, NumPy.
- **Federated Learning**: Flower Framework (`flwr`), Federated Averaging (`FedAvg`), IID & Non-IID dataset partitioning.
- **Graph Neural Network Module**: NetworkX Behavior Call Graph builder and PyTorch Graph Convolutional Network (GCN) layer.
- **Reporting Engine**: ReportLab PDF Generation.

---

## 3. System Architecture

```
[ Participating Android Marketplaces ]
  Marketplace A (IID Balanced)        Marketplace B (Ransomware-Heavy)
  Marketplace C (Benign-Heavy)        Marketplace D (Other Malware-Heavy)
  Marketplace E (Extreme Skew)
                     │ (Local Private Datasets)
                     ▼
[ Local Behavioral Feature Extraction ]
  ├── Static Analysis: Permissions, DEX String Scanning, Manifest Components
  ├── Dynamic Telemetry: Shannon Entropy (>7.5 bits), File Write Velocity, Overlay Tracing
  └── System Call Monitor: sys_openat, sys_write, sys_renameat, sys_unlinkat
                     │
                     ▼
[ Local Client Model Training (PyTorch) ]
  Local SGD: 2 Epochs, Adam Optimizer, Cross-Entropy Loss
                     │ (Model Weight Updates ONLY - Zero Raw Data)
                     ▼
[ Federated Learning Server (Flower FedAvg) ]
  Aggregation: w_{t+1} = \sum_{k=1}^K (n_k / n) * w_{t+1}^k
  Evaluates Global Model on Held-Out Validation Test Set
                     │
                     ▼
[ Collaborative Threat Intelligence Sharing Feed ]
  ├── Privacy-Sanitized Behavioral Sequences & IOCs
  ├── Deduplication & Confidence Threshold Verification (>0.85)
  └── Peer Broadcast to all 5 Marketplaces
                     │
                     ▼
[ Enterprise Cybersecurity Dashboard (React + Vite) ]
  10 Specialized Modules for Monitoring, APK Upload, Forensic PDF Reports
```

---

## 4. Windows Execution & Quickstart Guide

Developing on Windows with VS Code:

### Prerequisites
- Python 3.10+ (Tested on Python 3.14.3 / 3.12 / 3.11)
- Node.js 18+ (Tested on Node.js v24.14.1, npm 11.11.0)
- VS Code or preferred IDE

### Step 1: Install Dependencies & Setup Environment
Open PowerShell or Command Prompt in the project root:
```bash
setup_environment.bat
```
*Alternatively, run manually:*
```bash
python -m pip install -r requirements.txt
cd backend
python -c "import app; from app.database.init_db import init_database; init_database()"
python -c "import app; from datasets.dataset_generator import build_all_marketplace_datasets; build_all_marketplace_datasets()"
python -c "import app; from datasets.generate_sample_apks import generate_all_sample_apks; generate_all_sample_apks()"
cd ../frontend
npm install
npm run build
```

### Step 2: Start the System
You can launch both servers simultaneously with one click:
```bash
run_full_system.bat
```

Or run individually:
- **Terminal 1 (Backend API & Static Server)**:
  ```bash
  run_backend.bat
  # Server starts at http://127.0.0.1:8000
  # Swagger Interactive Docs: http://127.0.0.1:8000/docs
  ```
- **Terminal 2 (React Vite Dashboard Dev Server)**:
  ```bash
  run_frontend.bat
  # Dashboard opens at http://localhost:5173
  ```

---

## 5. Default Demonstration Credentials

- **Username**: `analyst`
- **Password**: `CyberSec2026!`
- *Alternatively, click the "Lead Analyst" or "Marketplace Node" fast one-click login buttons on the Authentication page.*

---

## 6. Running Test Suite

Verify all static parsers, behavior diagnostics, FedAvg aggregation, threat intelligence validation, and PDF generation:
```bash
cd backend
python -m pytest tests/test_full_system.py -v
```
Expected output:
```
tests/test_full_system.py::test_static_apk_parsing PASSED                [ 14%]
tests/test_full_system.py::test_permission_and_api_analysis PASSED       [ 28%]
tests/test_full_system.py::test_dynamic_telemetry_analysis PASSED        [ 42%]
tests/test_full_system.py::test_full_behavioral_classification PASSED    [ 57%]
tests/test_full_system.py::test_federated_averaging_aggregation PASSED   [ 71%]
tests/test_full_system.py::test_threat_intelligence_privacy_validation PASSED [ 85%]
tests/test_full_system.py::test_pdf_report_generation PASSED             [100%]
======================== 7 passed in 6.76s ========================
```

---

## 7. REST API Endpoints

| Category | Method | Endpoint | Description |
| :--- | :--- | :--- | :--- |
| **Auth** | `POST` | `/api/auth/login` | Authenticates operator credentials and returns token |
| | `POST` | `/api/auth/register` | Registers new marketplace security analyst |
| **APK** | `POST` | `/api/apk/upload` | Multipart upload for Android APK packages |
| | `POST` | `/api/apk/analyze` | Executes full static + dynamic analysis pipeline |
| | `GET` | `/api/apk/history` | Lists past uploaded applications |
| | `GET` | `/api/apk/result/{id}` | Detailed forensic analysis result |
| **Behavior**| `GET` | `/api/behavior/{id}` | Deep behavioral signals and graph topology |
| | `POST` | `/api/behavior/analyze` | Instantaneous evaluation of custom permissions/APIs |
| **Federated**| `POST`| `/api/federated/start` | Triggers N collaborative FedAvg rounds |
| | `GET` | `/api/federated/status` | Real-time round progress and loss telemetry |
| | `GET` | `/api/federated/clients` | Status and local dataset sizes for 5 marketplaces |
| | `GET` | `/api/federated/rounds` | Historical accuracy and loss convergence curve |
| | `GET` | `/api/federated/performance` | Centralized vs. Local vs. Global comparison |
| **Threat TI**| `POST`| `/api/threat-intelligence` | Submits validated privacy-safe threat IOC |
| | `GET` | `/api/threat-intelligence` | Retrieves collaborative threat intelligence feed |
| | `GET` | `/api/threat-intelligence/{id}` | Threat detail and sharing audit trail |
| **Model** | `POST` | `/api/model/train` | Retrains centralized baseline classifiers |
| | `GET` | `/api/model/performance` | Precision, recall, F1, and confusion matrices |
| | `GET` | `/api/model/predict/{id}` | Global neural network inference for APK |
| **Reports** | `GET` | `/api/reports` | Lists generated forensic reports |
| | `GET` | `/api/reports/download/{id}` | Downloads ReportLab generated PDF report |
| **System** | `GET` | `/api/health` | Diagnostic status and database connectivity |
