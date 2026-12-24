import os
import struct
import unittest

from sketchcheck.pe_inspector import inspect_pe, shannon_entropy


def build_synthetic_pe(
    section_name: bytes = b"UPX0\x00\x00\x00\x00",
    section_data: bytes = b"\x90" * 64,
    import_funcs: list[str] | None = None,
    manifest_xml: bytes = b"",
    overlay: bytes = b"",
) -> bytes:
    """Build a minimal valid PE32 binary for pure-Python static parser tests."""
    pe_offset = 0x80
    dos = bytearray(pe_offset)
    dos[0:2] = b"MZ"
    struct.pack_into("<I", dos, 0x3C, pe_offset)

    # Optional header size = 224 (standard PE32 with 16 data directories)
    opt_size = 224
    coff = struct.pack("<HHIIIHH", 0x014C, 1, 0, 0, 0, opt_size, 0x0102)
    opt = bytearray(opt_size)
    struct.pack_into("<H", opt, 0, 0x10B)  # PE32 magic

    sec_raw_offset = 0x200
    sec_rva = 0x1000

    body = bytearray(section_data)
    if manifest_xml:
        body.extend(manifest_xml)

    if import_funcs:
        # Place import descriptor table at start of appended block inside section
        imp_start_in_sec = len(body)
        imp_rva = sec_rva + imp_start_in_sec
        struct.pack_into("<II", opt, 96 + 8, imp_rva, 40)

        # Descriptor table (2 entries: kernel32.dll + null terminator = 40 bytes)
        desc_size = 40
        thunk_start = imp_start_in_sec + desc_size
        thunk_count = len(import_funcs) + 1
        thunk_size = thunk_count * 4
        dll_name_off = thunk_start + thunk_size
        dll_name = b"KERNEL32.dll\x00"
        hints_off = dll_name_off + len(dll_name)

        hint_rvas = []
        hint_blob = bytearray()
        for fn in import_funcs:
            hint_rvas.append(sec_rva + hints_off + len(hint_blob))
            hint_blob.extend(b"\x00\x00" + fn.encode("ascii") + b"\x00")

        desc = struct.pack("<IIIII", sec_rva + thunk_start, 0, 0, sec_rva + dll_name_off, sec_rva + thunk_start)
        desc += b"\x00" * 20
        thunks = b"".join(struct.pack("<I", rva) for rva in hint_rvas) + b"\x00\x00\x00\x00"
        body.extend(desc + thunks + dll_name + hint_blob)

    # Pad section raw size
    raw_size = len(body)
    sec_hdr = struct.pack(
        "<8sIIIIIIHHI",
        section_name.ljust(8, b"\x00")[:8],
        raw_size,
        sec_rva,
        raw_size,
        sec_raw_offset,
        0, 0, 0, 0,
        0x60000020,
    )

    out = bytearray(dos) + b"PE\x00\x00" + coff + opt + sec_hdr
    if len(out) < sec_raw_offset:
        out.extend(b"\x00" * (sec_raw_offset - len(out)))
    out.extend(body)
    out.extend(overlay)
    return bytes(out)


class TestPEInspector(unittest.TestCase):
    def test_shannon_entropy_bounds(self):
        self.assertEqual(shannon_entropy(b""), 0.0)
        self.assertEqual(shannon_entropy(b"A" * 1024), 0.0)
        self.assertGreater(shannon_entropy(os.urandom(8192)), 7.5)

    def test_non_pe_and_malformed_pe(self):
        res_txt = inspect_pe(b"just plain text")
        self.assertFalse(res_txt["is_pe"])

        bad_mz = b"MZ" + b"\x00" * 100
        res_bad = inspect_pe(bad_mz)
        self.assertTrue(res_bad["is_pe"])
        self.assertFalse(res_bad["valid"])

    def test_synthetic_pe_sections_imports_manifest_overlay(self):
        pe = build_synthetic_pe(
            section_name=b"UPX0",
            section_data=os.urandom(4096),
            import_funcs=["VirtualAllocEx", "WriteProcessMemory", "CreateRemoteThread", "SetWindowsHookExA"],
            manifest_xml=b'<requestedExecutionLevel level="requireAdministrator" />',
            overlay=b"X" * 2048,
        )
        res = inspect_pe(pe)
        self.assertTrue(res["is_pe"])
        self.assertTrue(res["valid"])
        self.assertEqual(res["architecture"], "x86 (32-bit)")
        self.assertIn("UPX0", res["suspicious_sections"])
        self.assertIn("process_injection", res["suspicious_api_hits"])
        self.assertIn("keylogging_hooks", res["suspicious_api_hits"])
        self.assertEqual(res["uac_level"], "requireAdministrator")
        self.assertEqual(res["overlay_bytes"], 2048)
        # Verify the packed random section itself is caught with high entropy (> 7.5)
        self.assertGreater(res["sections"][0]["entropy"], 7.5)

    def test_synthetic_pe64_imports(self):
        pe_offset = 0x80
        dos = bytearray(pe_offset)
        dos[0:2] = b"MZ"
        struct.pack_into("<I", dos, 0x3C, pe_offset)

        opt_size = 240  # Standard PE32+ optional header
        coff = struct.pack("<HHIIIHH", 0x8664, 1, 0, 0, 0, opt_size, 0x0022)
        opt = bytearray(opt_size)
        struct.pack_into("<H", opt, 0, 0x20B)  # PE32+ magic

        sec_raw_offset = 0x200
        sec_rva = 0x1000
        # Put a 64-bit import table for CryptUnprotectData
        desc_size = 40
        thunk_start = desc_size
        thunk_size = 16  # 2 x 8-byte entries
        dll_name_off = thunk_start + thunk_size
        dll_name = b"CRYPT32.dll\x00"
        hint_off = dll_name_off + len(dll_name)
        hint_blob = b"\x00\x00CryptUnprotectData\x00"

        desc = struct.pack("<IIIII", sec_rva + thunk_start, 0, 0, sec_rva + dll_name_off, sec_rva + thunk_start) + b"\x00" * 20
        thunks = struct.pack("<QQ", sec_rva + hint_off, 0)
        body = desc + thunks + dll_name + hint_blob

        struct.pack_into("<II", opt, 112 + 8, sec_rva, 40)
        sec_hdr = struct.pack("<8sIIIIIIHHI", b".text\x00\x00\x00", len(body), sec_rva, len(body), sec_raw_offset, 0, 0, 0, 0, 0x60000020)

        out = bytearray(dos) + b"PE\x00\x00" + coff + opt + sec_hdr
        out.extend(b"\x00" * (sec_raw_offset - len(out)))
        out.extend(body)

        res = inspect_pe(bytes(out))
        self.assertTrue(res["valid"])
        self.assertEqual(res["architecture"], "x64 (64-bit)")
        self.assertIn("credential_access", res["suspicious_api_hits"])


if __name__ == "__main__":
    unittest.main()
