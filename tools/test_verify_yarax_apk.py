import tempfile
import unittest
import zipfile
from pathlib import Path

from verify_yarax_apk import EXPECTED_ABIS, EXPECTED_ELF, LIBRARY_NAME, verify_apk


def elf_library(abi: str) -> bytes:
    elf_class, machine = EXPECTED_ELF[abi]
    header = bytearray(20)
    header[:4] = b"\x7fELF"
    header[4] = elf_class
    header[5] = 1  # little-endian
    header[18:20] = machine.to_bytes(2, byteorder="little")
    return bytes(header) + b"compiled-native-code"


class VerifyYaraXApkTest(unittest.TestCase):
    def make_apk(self, entries: dict[str, bytes]) -> Path:
        temporary = tempfile.NamedTemporaryFile(suffix=".apk", delete=False)
        temporary.close()
        path = Path(temporary.name)
        with zipfile.ZipFile(path, "w") as apk:
            for name, content in entries.items():
                apk.writestr(name, content)
        self.addCleanup(path.unlink, missing_ok=True)
        return path

    def test_accepts_correct_elf_libraries_for_all_expected_abis(self) -> None:
        apk = self.make_apk(
            {f"lib/{abi}/{LIBRARY_NAME}": elf_library(abi) for abi in EXPECTED_ABIS}
        )
        self.assertEqual(len(EXPECTED_ABIS), len(verify_apk(apk)))

    def test_rejects_missing_abi(self) -> None:
        entries = {
            f"lib/{abi}/{LIBRARY_NAME}": elf_library(abi)
            for abi in EXPECTED_ABIS[:-1]
        }
        with self.assertRaisesRegex(ValueError, "x86_64"):
            verify_apk(self.make_apk(entries))

    def test_rejects_empty_or_truncated_native_library(self) -> None:
        entries = {f"lib/{abi}/{LIBRARY_NAME}": elf_library(abi) for abi in EXPECTED_ABIS}
        entries[f"lib/{EXPECTED_ABIS[0]}/{LIBRARY_NAME}"] = b""
        with self.assertRaisesRegex(ValueError, "truncated"):
            verify_apk(self.make_apk(entries))

    def test_rejects_wrong_elf_machine_for_abi(self) -> None:
        entries = {f"lib/{abi}/{LIBRARY_NAME}": elf_library(abi) for abi in EXPECTED_ABIS}
        entries[f"lib/arm64-v8a/{LIBRARY_NAME}"] = elf_library("x86_64")
        with self.assertRaisesRegex(ValueError, "e_machine"):
            verify_apk(self.make_apk(entries))

    def test_rejects_non_elf_file_with_so_suffix(self) -> None:
        entries = {f"lib/{abi}/{LIBRARY_NAME}": elf_library(abi) for abi in EXPECTED_ABIS}
        entries[f"lib/armeabi-v7a/{LIBRARY_NAME}"] = b"not-an-elf-file" * 2
        with self.assertRaisesRegex(ValueError, "not an ELF"):
            verify_apk(self.make_apk(entries))


if __name__ == "__main__":
    unittest.main()
