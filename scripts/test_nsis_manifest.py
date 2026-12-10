"""Tests for the Windows uninstaller's staged file inventory."""
import importlib.util
import os
from pathlib import Path
import stat
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch

spec = importlib.util.spec_from_file_location('manifest', Path(__file__).with_name('nsis-manifest.py'))
manifest = importlib.util.module_from_spec(spec)
spec.loader.exec_module(manifest)


class ManifestTest(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.stage = Path(tmp.name) / 'stage'
        self.stage.mkdir()
        self.output = self.stage.parent / 'uninstall.nsh'

    def generate(self):
        manifest.generate(self.stage, self.output)
        return self.output.read_text(encoding='utf-8-sig').splitlines()

    def test_complete_deterministic_manifest(self):
        for directory in ('platforms/empty', 'b', 'a'):
            (self.stage / directory).mkdir(parents=True)
        for file in ('platforms/plugin.dll', 'a/新 $ plugin', 'app.exe'):
            (self.stage / file).touch()
        self.assertEqual(self.generate(), [
            r'Delete "$INSTDIR\a\新 $$ plugin"', r'Delete "$INSTDIR\app.exe"',
            r'Delete "$INSTDIR\platforms\plugin.dll"', r'RMDir "$INSTDIR\platforms\empty"',
            r'RMDir "$INSTDIR\a"', r'RMDir "$INSTDIR\b"', r'RMDir "$INSTDIR\platforms"',
            r'Delete "$INSTDIR\Uninstall.exe"', 'SetOutPath "$LOCALAPPDATA"', 'RMDir "$INSTDIR"',
        ])

    def test_quote_escaping(self):
        self.assertEqual(manifest.quoted('dir/a"$'), r'"$INSTDIR\dir\a$\"$$"')

    def test_reject_reserved_file_or_directory(self):
        path = self.stage / 'UNINSTALL.EXE'
        path.touch()
        with self.assertRaises(ValueError):
            self.generate()
        path.unlink()
        path.mkdir()
        with self.assertRaises(ValueError):
            self.generate()

    def test_missing_or_non_directory_stage(self):
        self.stage.rmdir()
        with self.assertRaises(FileNotFoundError):
            self.generate()
        self.stage.touch()
        with self.assertRaises(ValueError):
            self.generate()

    def test_unsafe_components(self):
        for name in ('x\nDelete', 'x\t', 'del\x7f', 'a*b', 'a?b', r'..\file', 'a:b',
                     'CON.txt', 'a.', 'a ', '${NAME}', '$%TEMP%'):
            with self.subTest(name=name), self.assertRaises(ValueError):
                manifest.validate_name(name)

    def test_reparse_attribute_without_symlink_mode(self):
        info = SimpleNamespace(st_file_attributes=stat.FILE_ATTRIBUTE_REPARSE_POINT, st_mode=stat.S_IFDIR)
        with patch.object(Path, 'lstat', return_value=info), self.assertRaisesRegex(ValueError, 'reparse'):
            manifest.checked_mode(self.stage)

    @unittest.skipIf(os.name == 'nt', 'symlink privileges vary on Windows')
    def test_links_at_root_and_below(self):
        link = self.stage / 'link'
        for target in (self.stage.parent, self.output):
            link.symlink_to(target)
            with self.assertRaises(ValueError):
                self.generate()
            link.unlink()
        self.stage.rmdir()
        self.stage.symlink_to(self.stage.parent)
        with self.assertRaises(ValueError):
            self.generate()

    def test_case_collision_leaves_previous_manifest_intact(self):
        path = self.stage / 'Plugin'
        path.mkdir()
        if (self.stage / 'plugin').exists():
            self.skipTest('requires a case-sensitive filesystem')
        (self.stage / 'plugin').touch()
        self.output.write_text('previous')
        with self.assertRaises(ValueError):
            self.generate()
        self.assertEqual(self.output.read_text(), 'previous')

    def test_reject_output_inside_stage(self):
        with self.assertRaises(ValueError):
            manifest.generate(self.stage, self.stage / 'manifest.nsh')
