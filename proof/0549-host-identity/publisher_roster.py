"""Match a held System32 reader's byte facts to the corresponding Microsoft CSV."""

from dataclasses import dataclass
import re


@dataclass(frozen=True)
class PublisherImage:
    release_commit: str
    csv_sha256: str
    file_version: str
    modules: dict[str, tuple[tuple[int, str], ...]]


ROSTER = {
    ("20261207.335.1", "10.0.26100.33828", "KB5136489"): PublisherImage(
        "d7269aebcabad5f421566ae9484af8a22566dc81",
        "6bc1747eba8d67bcb9a8650b5d65a98b88d098fbe5096aae9dd66b04d99a2db4",
        "10.0.26100.33822",
        {
            "kernel32.dll": (
                (211760, "54822c7aa2e414092250d14a864fbc2a2b49312e47255a34665e1a246195f5b5"),
                (853672, "77e618cfe3bbeef3211655d1b0b0dad622a2cfe5405f1fc4d5e63e48b3c35283"),
                (167272, "612afa1e13f29dcd8e287659ad78f9f8a2a8fdca7b6c16583544eb6fd2fced90"),
                (699384, "3cc96d4b58c03ec71da79de8bc4b7266fd188db47246e402335404b7d17f79bc"),
            ),
            "kernelbase.dll": (
                (4167248, "144a2c1d4a22f595c7d40989c49a12a23df8ff1fb1fa4c03f1b9ae9757e77004"),
                (2924896, "1126a361e19576a1570813e2157044ce406725029e505fe3409821cf213485f6"),
            ),
            "ntdll.dll": (
                (2541688, "4092c01cb70e15a956d76ca43366a6e324f1154eab7bf7636fe13236215c578a"),
                (1851744, "ea717959880025671f87a94a1f20508e7d7e1e9ee7ea7304c02b0c4a82d93ff3"),
            ),
        },
    ),
    ("20261213.340.1", "10.0.26100.34034", "KB5143580"): PublisherImage(
        "e0e698c0069024388ecf0f892e63270d337dc4ca",
        "4ba855565d4092d7e2557322dff98e0d5335ea4996c76e3f3421897d5d61bae5",
        "10.0.26100.34029",
        {
            "kernel32.dll": (
                (167328, "00d7176a750845877ec7779beb5563466431e7572afebef1aa0bd67fa4041b46"),
                (211792, "e05b8991b4eaa67ce466225b25b5cb83280a9c05d389956467305eb3a23bb843"),
                (699432, "e5449c1cc7f6eca4c10dad5ad17bb69f8adcf716309ce18417ddb1ac31f2feb9"),
                (857856, "ea6ea7ae7fc4c8231e8703a20c669381ef0573122d28cda85fed8ba9d739313b"),
            ),
            "kernelbase.dll": (
                (2925512, "6ae9f0c594fa41a12fcf408f458e5fc42336c9a6cccc28458892bbf0ae7a0911"),
                (4167280, "952accd89723981d0bfae2c21f0ea4efbd5de85c698c5b5639d4c6109a14ff83"),
            ),
            "ntdll.dll": (
                (1851840, "ea9b396129472b310342af3356d64498f0d5cf8fc1eac6c40b90410647f21ead"),
                (2541760, "f47edd6fd2263b2d0336b4e0d37e4ff28c1186e4345befbb5dda2998884858cf"),
            ),
        },
    ),
}


def match_system_candidate(
    image_version: str,
    published_nt_build: str,
    servicing_kb: str,
    release_commit: str,
    role: str,
    machine: int,
    pe_magic: int,
    file_version: str,
    size: int,
    sha256: str,
) -> str:
    """Return the exact publisher CSV digest for one matching held-file tuple."""
    if any(type(value) is not str for value in
           (image_version, published_nt_build, servicing_kb, release_commit, role, file_version, sha256)):
        raise ValueError("Invalid publisher match input")
    image = ROSTER.get((image_version, published_nt_build, servicing_kb))
    if image is None or image.release_commit != release_commit or role not in image.modules:
        raise ValueError("Image or system file role is outside the publisher roster")
    if (type(machine) is not int or machine != 0x8664 or type(pe_magic) is not int or pe_magic != 0x20B
            or file_version != image.file_version or type(size) is not int or size <= 0
            or re.fullmatch("[0-9a-f]{64}", sha256) is None):
        raise ValueError("Held system file is outside the AMD64 PE32+ publisher scope")
    if image.modules[role].count((size, sha256)) != 1:
        raise ValueError("Held system file does not select a unique publisher record")
    return image.csv_sha256
