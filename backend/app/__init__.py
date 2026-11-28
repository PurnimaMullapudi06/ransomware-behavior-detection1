"""
Backend App Package Initialization.
Ensures seamless namespace resolution across both 'backend' and 'app' packages.
"""

import sys
from pathlib import Path

backend_dir = Path(__file__).resolve().parent.parent
base_dir = backend_dir.parent

for p in [str(backend_dir), str(base_dir)]:
    if p not in sys.path:
        sys.path.insert(0, p)

for mod in ["analysis", "ml", "federated", "threat_intelligence", "graph", "reports"]:
    try:
        import importlib
        m = importlib.import_module(mod)
        sys.modules[f"app.{mod}"] = m
        globals()[mod] = m
    except Exception:
        pass
