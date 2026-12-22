"""Game-name check and saved-anchor comparison. The name is assembled so it is not in this file."""

import io
import tarfile
import tempfile
import unittest
from pathlib import Path
from unittest import mock

import httpx

from bot import anchor_snapshot, name_scan
from bot.repo_validator import (
    PublicRepoValidator,
    ValidationReport,
    _deterministic_remediation,
    apply_name_scan,
    format_validation_embed,
    line_overlap_ratio,
)

NAME = "G" + "TA"


def archive(files: dict[str, bytes]) -> bytes:
    out = io.BytesIO()
    with tarfile.open(fileobj=out, mode="w:gz") as tar:
        for path, data in files.items():
            info = tarfile.TarInfo("repo-main/" + path)
            info.size = len(data)
            tar.addfile(info, io.BytesIO(data))
    return out.getvalue()


class NameTests(unittest.TestCase):
    def test_pattern(self) -> None:
        for text in (NAME, f"the {NAME} VI patches", f"{NAME}VI", f"{NAME.lower()}6", f"{NAME.lower()}_vi_build",
                     f"{NAME}-V", f"{NAME.lower()}_handling", f"my_{NAME.lower()}", "Grand " + "Theft Auto", "grand_" + "theft_auto"):
            self.assertTrue(name_scan.GAME_NAME_RE.search(text), text)
        for text in ("gtag('config')", "vegta", NAME + "O", "gtable", "xgta1", "target", "Grand Theater",
                     "\u012b" + NAME.lower(), f'"{NAME.lower()}_" + token', "J9.G4-gt" + "A.hMuX"):
            self.assertFalse(name_scan.GAME_NAME_RE.search(text), text)

    def test_one_mention_scores_100(self) -> None:
        report = ValidationReport("o/r", "main", "MIT", 1, 1, source_files=1)
        self.assertEqual(report.dmca_risk_score, 0)
        apply_name_scan(report, name_scan.NameScan(["src/patches.rs:1"]))
        self.assertEqual((report.dmca_risk_score, report.overall_status), (100, "FAIL"))
        text = str(format_validation_embed(report))
        self.assertIn("src/patches.rs:1", text)
        self.assertNotIn("restricted/proprietary file", text)
        self.assertIn("Game Name", _deterministic_remediation(report))

    def test_partial_scan_is_reported(self) -> None:
        report = ValidationReport("o/r", "main", "MIT", 1, 1, source_files=1)
        apply_name_scan(report, name_scan.NameScan(complete=False))
        self.assertEqual(report.dmca_risk_score, 0)
        self.assertIn("Name check incomplete", str(format_validation_embed(report)))


class RepositoryScanTests(unittest.IsolatedAsyncioTestCase):
    async def scan(self, handler, paths):
        async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as client:
            return await name_scan.scan_repository(
                client, archive_url="https://h/a.tar.gz", raw_url=lambda p: f"https://h/raw/{p}",
                tree_paths=paths, text_exts={".rs"})

    async def test_archive_reads_every_text_file(self) -> None:
        data = archive({"deep/a.rs": f"ok\n// {NAME} VI\n".encode(), "x.bin": NAME.encode() + b"x " * 9000 + b"\0",
                        "Cargo.lock": NAME.encode()})
        scan = await self.scan(lambda r: httpx.Response(200, content=data), ["deep/a.rs"])
        self.assertEqual((scan.locations, scan.complete), (["deep/a.rs:2"], True))

    async def test_falls_back_to_single_files(self) -> None:
        def handler(request):
            if request.url.path == "/raw/a.rs":
                return httpx.Response(200, text=NAME)
            return httpx.Response(404)
        scan = await self.scan(handler, ["a.rs"])
        self.assertEqual((scan.locations, scan.complete), (["a.rs:1"], True))
        self.assertFalse((await self.scan(handler, ["a.rs", "gone.rs"])).complete)
        self.assertFalse((await self.scan(handler, [])).complete)

    async def test_broken_archive_is_not_called_clean(self) -> None:
        scan = await self.scan(lambda r: httpx.Response(200, content=b"nope") if r.url.path.endswith("gz")
                               else httpx.Response(404), ["a.rs"])
        self.assertFalse(scan.complete)


class SnapshotTests(unittest.IsolatedAsyncioTestCase):
    async def test_blocked_anchor_gives_the_live_figure(self) -> None:
        import subprocess
        ref = "let alpha = compute(1);\nlet beta = compute(2);\nlet beta = compute(2);\nlarp_call(alpha);\n"
        target = "let alpha = compute(1);\nlet beta = compute(2);\nlet other = 12345;\nvodka_call(alpha);\n"
        with tempfile.TemporaryDirectory() as tmp:
            clone = Path(tmp, "clone"); clone.mkdir()
            (clone / "a.rs").write_text(ref)
            for args in (["init", "-q"], ["add", "."], ["-c", "user.name=t", "-c", "user.email=t@t", "-c", "commit.gpgsign=false", "commit", "-qm", "x"]):
                subprocess.run(["git", "-C", str(clone), *args], check=True)
            with mock.patch.object(anchor_snapshot, "SNAPSHOT_DIR", Path(tmp, "snaps")):
                anchor_snapshot.build(str(clone), "Own/Er")
                validator = PublicRepoValidator()

                def handler(request):
                    if request.url.host == "api.github.com":
                        return httpx.Response(451)
                    return httpx.Response(200, text=target)
                async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as client:
                    tree = await validator._get_cached_anchor_tree(client, "own/er")
                    self.assertEqual(tree[0], anchor_snapshot.SNAPSHOT_HOST)
                    matches, _ = await validator._compute_line_verified_overlap(
                        client, "github.com", "x/y", "main", [("a.rs", "0", 100)], {"V": tree})
        self.assertAlmostEqual(matches[0][4], 100 * line_overlap_ratio(target, ref))
        self.assertAlmostEqual(matches[0][4], 75.0)


if __name__ == "__main__":
    unittest.main()
