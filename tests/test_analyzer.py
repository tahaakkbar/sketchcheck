import json
import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from sketchcheck.analyzer import analyze_file
from sketchcheck.cli import format_report_text, main as cli_main
from test_pe_inspector import build_synthetic_pe


class TestAnalyzer(unittest.TestCase):
    def test_clean_text_file_is_green(self):
        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp) / "notes.txt"
            p.write_text("Just a harmless grocery list.\n- Milk\n- Eggs\n", encoding="utf-8")
            report = analyze_file(p, check_signature=False)
            self.assertEqual(report["color"], "green")
            self.assertEqual(report["verdict"], "LOOKS CLEAN")
            self.assertLess(report["risk_score"], 25)
            text = format_report_text(report, use_color=False)
            self.assertIn("LOOKS CLEAN", text)

    def test_empty_file_does_not_crash(self):
        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp) / "empty.bin"
            p.write_bytes(b"")
            report = analyze_file(p, check_signature=False)
            self.assertEqual(report["color"], "green")

    def test_double_extension_disguised_pe_is_red(self):
        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp) / "receipt.pdf.exe"
            p.write_bytes(
                build_synthetic_pe(
                    section_name=b"UPX0",
                    section_data=os.urandom(4096),
                    import_funcs=["VirtualAllocEx", "WriteProcessMemory"],
                )
            )
            report = analyze_file(p, check_signature=False)
            self.assertEqual(report["color"], "red")
            self.assertEqual(report["verdict"], "SKETCHY")
            self.assertGreaterEqual(report["risk_score"], 55)

    def test_magic_mismatch_jpg_that_is_exe(self):
        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp) / "vacation.jpg"
            p.write_bytes(build_synthetic_pe(section_name=b".text"))
            report = analyze_file(p, check_signature=False)
            titles = " ".join(r["title"] for r in report["reasons"])
            self.assertIn("does not match", titles)
            self.assertIn(report["color"], ("yellow", "red"))

    def test_virustotal_mocked_detection(self):
        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp) / "sample.bin"
            p.write_bytes(b"test sample")
            with patch("sketchcheck.analyzer.lookup_hash") as mock_vt:
                mock_vt.return_value = {
                    "checked": True,
                    "found": True,
                    "malicious": 18,
                    "suspicious": 2,
                    "undetected": 50,
                    "harmless": 0,
                }
                report = analyze_file(p, check_signature=False, check_vt=True, vt_api_key="dummy")
                self.assertEqual(report["color"], "red")
                self.assertGreaterEqual(report["risk_score"], 55)

    def test_missing_file_raises_and_cli_exit_code(self):
        with self.assertRaises(FileNotFoundError):
            analyze_file("does_not_exist_12345.exe")
        code = cli_main(["scan", "does_not_exist_12345.exe", "--no-sig"])
        self.assertEqual(code, 3)

    def test_cli_json_output_clean(self):
        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp) / "readme.txt"
            p.write_text("clean file", encoding="utf-8")
            import io
            from contextlib import redirect_stdout
            buf = io.StringIO()
            with redirect_stdout(buf):
                code = cli_main(["scan", str(p), "--json", "--no-sig"])
            self.assertEqual(code, 0)
            parsed = json.loads(buf.getvalue())
            self.assertEqual(parsed["verdict"], "LOOKS CLEAN")

    def test_rlo_and_space_padding_detection(self):
        with tempfile.TemporaryDirectory() as tmp:
            p1 = Path(tmp) / "invoice\u202eexe.pdf"
            p1.write_bytes(b"hello")
            r1 = analyze_file(p1, check_signature=False)
            self.assertIn("Filename spoofing", " ".join(x["title"] for x in r1["reasons"]))

            p2 = Path(tmp) / "report.pdf       .exe"
            p2.write_bytes(build_synthetic_pe(section_name=b".text"))
            r2 = analyze_file(p2, check_signature=False)
            self.assertIn("blank-space padding", " ".join(x["title"] for x in r2["reasons"]))

    def test_diluted_overall_entropy_still_flags_packed_section(self):
        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp) / "packed_padded.exe"
            p.write_bytes(build_synthetic_pe(section_name=b".text", section_data=os.urandom(4096), overlay=b"A" * 20000))
            report = analyze_file(p, check_signature=False)
            self.assertIn("Packed/encrypted section", " ".join(x["title"] for x in report["reasons"]))

    def test_corrupt_zip_and_binary_script_never_crash(self):
        with tempfile.TemporaryDirectory() as tmp:
            bad_zip = Path(tmp) / "broken.zip"
            bad_zip.write_bytes(b"PK\x03\x04garbage_not_a_real_zip")
            r1 = analyze_file(bad_zip, check_signature=False)
            self.assertIn(r1["color"], ("green", "yellow", "red"))

            bin_ps1 = Path(tmp) / "weird.ps1"
            bin_ps1.write_bytes(bytes(range(256)))
            r2 = analyze_file(bin_ps1, check_signature=False)
            self.assertIn(r2["color"], ("green", "yellow", "red"))


if __name__ == "__main__":
    unittest.main()
