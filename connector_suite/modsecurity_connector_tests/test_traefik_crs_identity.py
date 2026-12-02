"""Prepared CRS identity keeps Includes inside reviewed source/config roots."""
from pathlib import Path
from tempfile import TemporaryDirectory
from types import SimpleNamespace
import unittest
import os
from unittest.mock import patch
from modsecurity_test_framework.traefik_crs_identity import prepared_crs_identity, _read_regular, _IncludeClosure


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

    def test_explicit_external_source_and_runtime_roots_and_unsafe_paths(self):
        with TemporaryDirectory() as temporary:
            root = Path(temporary)
            source = root / "crs-source/coreruleset"
            runtime = root / "build-crs/crs-runtime"
            framework = root / "framework"
            (source / "rules").mkdir(parents=True)
            runtime.mkdir(parents=True)
            (framework / "ci/lib").mkdir(parents=True)
            pins = ('CRS_RELEASE_TAG="v4.30.0"\nCRS_APPROVED_COMMIT="' + 'a' * 40
                    + '"\nCRS_APPROVED_REPO_URL="https://github.com/coreruleset/coreruleset.git"\n')
            (framework / "ci/lib/common.sh").write_text(pins)
            rule = source / "rules/one.conf"
            rule.write_text("SecRuleEngine On\n")
            entry = runtime / "modsecurity-crs-preamble.conf"
            entry.write_text(f'Include "{source}/rules/*.conf"\n')
            kwargs = dict(framework_root=framework, source_root=source, runtime_root=runtime)
            with patch("modsecurity_test_framework.traefik_crs_identity.subprocess.run", return_value=SimpleNamespace(returncode=0)):
                receipt = prepared_crs_identity(entry, **kwargs)
                self.assertEqual([item["path"] for item in receipt["files"]], [str(entry), str(rule)])
                foreign = root / "foreign.conf"
                foreign.write_text("SecRuleEngine Off\n")
                link = runtime / "link"
                link.symlink_to(source, target_is_directory=True)
                fifo = runtime / "fifo"
                os.mkfifo(fifo)
                for path in (foreign, runtime / ".." / "foreign.conf", link / "rules/one.conf", fifo):
                    with self.subTest(path=path):
                        with self.assertRaises(ValueError):
                            _read_regular(path, (source, runtime))
                foreign_entry = root / "other/config/entry.conf"
                foreign_entry.parent.mkdir(parents=True)
                foreign_entry.write_text(entry.read_text())
                with self.assertRaises(ValueError):
                    prepared_crs_identity(foreign_entry, **kwargs)

    def test_repeated_includes_read_each_unique_path_once(self):
        with TemporaryDirectory() as temporary:
            root = Path(temporary)
            rule = root / "rule.conf"
            rule.write_text("SecRuleEngine On\n")
            nested = root / "nested.conf"
            nested.write_text(f'Include "{rule}"\n' * 20)
            entry = root / "entry.conf"
            entry.write_text((f'Include "{nested}"\nInclude "{rule}"\n') * 20)
            closure = _IncludeClosure((root,))
            with patch("modsecurity_test_framework.traefik_crs_identity._read_regular", wraps=_read_regular) as read:
                closure.visit(entry)
                closure.visit(entry)
            self.assertEqual(read.call_count, 3)
            self.assertEqual([call.args[0] for call in read.call_args_list], [entry, nested, rule])
            self.assertEqual(len(closure.files), 3)

    def test_cycle_and_file_limit_are_rejected_before_another_content_read(self):
        with TemporaryDirectory() as temporary:
            root = Path(temporary)
            entry = root / "entry.conf"
            entry.write_text(f'Include "{entry}"\n')
            closure = _IncludeClosure((root,))
            with patch("modsecurity_test_framework.traefik_crs_identity._read_regular", wraps=_read_regular) as read:
                with self.assertRaisesRegex(ValueError, "recursive CRS Include"):
                    closure.visit(entry)
            self.assertEqual(read.call_count, 1)
            closure = _IncludeClosure((root,))
            closure.visited = {root / f"rule-{index}.conf" for index in range(512)}
            with patch("modsecurity_test_framework.traefik_crs_identity._read_regular", wraps=_read_regular) as read:
                with self.assertRaisesRegex(ValueError, "bounded file count"):
                    closure.visit(entry)
            read.assert_not_called()


if __name__ == "__main__":
    unittest.main()
