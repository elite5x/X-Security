#!/usr/bin/env python3
"""Fail the Android build if an APK omits a valid YARA-X JNI library for an ABI."""

from __future__ import annotations

import sys
import zipfile
from pathlib import Path

EXPECTED_ABIS = ("arm64-v8a", "armeabi-v7a", "x86_64")
LIBRARY_NAME = "libyarax_android.so"
# ELF e_machine values and ELF class for Android's standard ABI names.
EXPECTED_ELF = {
    "arm64-v8a": (2, 183),  # ELFCLASS64, EM_AARCH64
    "armeabi-v7a": (1, 40),  # ELFCLASS32, EM_ARM
    "x86_64": (2, 62),  # ELFCLASS64, EM_X86_64
}


def verify_apk(apk_path: Path) -> list[str]:
    if not apk_path.is_file():
        raise ValueError(f"APK not found: {apk_path}")

    expected = {f"lib/{abi}/{LIBRARY_NAME}" for abi in EXPECTED_ABIS}
    with zipfile.ZipFile(apk_path) as apk:
        names = set(apk.namelist())
        missing = sorted(expected - names)
        if missing:
            raise ValueError("missing YARA-X native library entries: " + ", ".join(missing))
        for name in sorted(expected):
            info = apk.getinfo(name)
            if info.file_size < 20:
                raise ValueError(f"YARA-X native library is empty or truncated: {name}")
            with apk.open(name) as library:
                header = library.read(20)
            abi = name.split("/")[1]
            expected_class, expected_machine = EXPECTED_ELF[abi]
            if header[:4] != b"\x7fELF":
                raise ValueError(f"YARA-X native library is not an ELF binary: {name}")
            if header[4] != expected_class or header[5] != 1:
                raise ValueError(f"YARA-X native library has the wrong ELF class/endianness: {name}")
            machine = int.from_bytes(header[18:20], byteorder="little")
            if machine != expected_machine:
                raise ValueError(
                    f"YARA-X native library has e_machine={machine}, expected {expected_machine}: {name}"
                )
    return sorted(expected)


def main(argv: list[str]) -> int:
    if len(argv) != 2:
        print(f"usage: {Path(argv[0]).name} <apk>", file=sys.stderr)
        return 2
    apk_path = Path(argv[1])
    try:
        entries = verify_apk(apk_path)
    except (OSError, zipfile.BadZipFile, ValueError) as error:
        print(f"YARA-X APK verification failed: {error}", file=sys.stderr)
        return 1
    print(f"YARA-X JNI packaged in {apk_path}: {', '.join(entries)}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
