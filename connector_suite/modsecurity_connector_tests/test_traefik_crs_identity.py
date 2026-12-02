"""Prepared CRS identity keeps Includes inside reviewed source/config roots."""
from pathlib import Path
from tempfile import TemporaryDirectory
from types import SimpleNamespace
import unittest
from unittest.mock import patch
from modsecurity_test_framework.traefik_crs_identity import prepared_crs_identity


class CrsIdentityTests(unittest.TestCase):
    def test_closure_and_pin_are_actual_and_rehashed(self):
        with TemporaryDirectory() as tmp:
            root = Path(tmp)
            source, runtime, framework = root / "source", root / "runtime", root / "framework"
            (source / "rules").mkdir(parents=True)
            runtime.mkdir()
            (framework / "ci/lib").mkdir(parents=True)
            (framework / "ci/lib/common.sh").write_text('CRS_RELEASE_TAG="v4.30.0"\nCRS_APPROVED_COMMIT="' + 'a' * 40 + '"\nCRS_APPROVED_REPO_URL="https://github.com/coreruleset/coreruleset.git"\n')
            rule = source / "rules/one.conf"
            rule.write_text('SecRule RESPONSE_BODY "@contains test" \\\n')
            entry = runtime / "entry.conf"
            entry.write_text(f'Include "{source}/rules/*.conf"\n')
            kwargs = dict(framework_root=framework, source_root=source, runtime_root=runtime)
            with patch("modsecurity_test_framework.traefik_crs_identity.subprocess.run", return_value=SimpleNamespace(returncode=0)):
                before = prepared_crs_identity(entry, **kwargs)
                self.assertEqual(before["version"], "v4.30.0")
                self.assertFalse(before["runtime_verified"])
                self.assertEqual(len(before["files"]), 2)
                rule.write_text("SecRuleEngine On\n")
                after = prepared_crs_identity(entry, **kwargs)
                self.assertNotEqual(before["include_closure_sha256"], after["include_closure_sha256"])
                entry.write_text('Include "/etc/passwd"\n')
                with self.assertRaises(ValueError):
                    prepared_crs_identity(entry, **kwargs)
                entry.write_text(f'Include "{entry}"\n')
                with self.assertRaises(ValueError):
                    prepared_crs_identity(entry, **kwargs)
                entry.write_text(f'Include "{source}/rules/*.conf"\n')
                rule.unlink()
                rule.symlink_to("/etc/passwd")
                with self.assertRaises(ValueError):
                    prepared_crs_identity(entry, **kwargs)
            with patch("modsecurity_test_framework.traefik_crs_identity.subprocess.run", return_value=SimpleNamespace(returncode=77)):
                with self.assertRaises(ValueError):
                    prepared_crs_identity(entry, **kwargs)


if __name__ == "__main__":
    unittest.main()
