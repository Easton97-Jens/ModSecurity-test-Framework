"""Catalog-only consumers must not require connector runtime dependencies."""
from __future__ import annotations

import os
from pathlib import Path
import subprocess
import sys
import unittest


ROOT = Path(__file__).resolve().parents[2]


class CatalogImportContextTest(unittest.TestCase):
    def test_root_only_catalog_import_does_not_load_hostruntime(self) -> None:
        code = """
import importlib.util
from pathlib import Path
import sys
root = Path(sys.argv[1])
sys.path.insert(0, str(root))
spec = importlib.util.spec_from_file_location('standalone_catalog', root / 'ci/checks/catalog/no_crs_baseline.py')
module = importlib.util.module_from_spec(spec)
spec.loader.exec_module(module)
assert module.load_catalog()['schema_version']
assert module.finalized_hostruntime_evidence({}, [], []) is None
assert 'modsecurity_test_framework.hostruntime_receipt' not in sys.modules
assert not any(name.startswith('modsecurity_connector_ci') for name in sys.modules)
print('catalog-only import passed')
"""
        result = subprocess.run(
            [sys.executable, "-I", "-B", "-c", code, str(ROOT)],
            cwd=ROOT, capture_output=True, text=True, check=False, timeout=30,
            env={**os.environ, "PYTHONDONTWRITEBYTECODE": "1", "PYTHONNOUSERSITE": "1"},
        )
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertEqual(result.stdout.strip(), "catalog-only import passed")


if __name__ == "__main__":
    unittest.main()
