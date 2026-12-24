import tempfile
import unittest
import zipfile
from pathlib import Path

from sketchcheck.archive_inspector import inspect_archive


class TestArchiveInspector(unittest.TestCase):
    def test_non_zip(self):
        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp) / "note.txt"
            p.write_text("hello", encoding="utf-8")
            res = inspect_archive(p)
            self.assertFalse(res["is_zip"])

    def test_detects_execs_traversal_double_ext_and_macros(self):
        with tempfile.TemporaryDirectory() as tmp:
            zp = Path(tmp) / "sketchy.zip"
            with zipfile.ZipFile(zp, "w", compression=zipfile.ZIP_DEFLATED) as zf:
                zf.writestr("readme.txt", "safe")
                zf.writestr("invoice.pdf.exe", b"MZtest")
                zf.writestr("../../evil.bat", "@echo off")
                zf.writestr("nested.zip", b"PK\x05\x06" + b"\x00" * 18)
                zf.writestr("word/vbaProject.bin", b"macrodata")
            res = inspect_archive(zp)
            self.assertTrue(res["is_zip"])
            self.assertIn("invoice.pdf.exe", res["double_extensions"])
            self.assertIn("../../evil.bat", res["traversal_paths"])
            self.assertIn("nested.zip", res["nested_archives"])
            self.assertTrue(res["has_office_macros"])

    def test_zip_bomb_ratio_detection(self):
        with tempfile.TemporaryDirectory() as tmp:
            zp = Path(tmp) / "bomb.zip"
            with zipfile.ZipFile(zp, "w", compression=zipfile.ZIP_DEFLATED) as zf:
                # 12 MiB of zeros compresses > 1000x
                zf.writestr("zeros.bin", b"\x00" * (12 * 1024 * 1024))
            res = inspect_archive(zp)
            self.assertTrue(res["zip_bomb_warning"])
            self.assertGreater(res["compression_ratio"], 100.0)


if __name__ == "__main__":
    unittest.main()
