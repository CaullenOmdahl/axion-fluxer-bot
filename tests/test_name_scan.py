"""Game-name check and saved-anchor comparison. The name is assembled so it is not in this file."""

import tempfile
import unittest
from pathlib import Path
from unittest import mock

from bot import anchor_snapshot, git_source, name_scan
from bot.repo_validator import (
    PublicRepoValidator,
    ValidationReport,
    _deterministic_remediation,
    apply_name_scan,
    format_validation_embed,
    line_overlap_ratio,
)
from tests.local_hosts import LocalHosts

NAME = "G" + "TA"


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
    def setUp(self) -> None:
        self.hosts = LocalHosts(self)

    async def scan(self, files):
        commit = self.hosts.commit("h/o/r", files)
        repo = git_source.GitRepo("https://h/o/r.git")
        self.addCleanup(repo.close)
        listing = await repo.files(await repo.fetch(commit))
        return repo, listing, await name_scan.scan_repository(repo, listing)

    async def test_reads_every_text_file(self) -> None:
        _, listing, scan = await self.scan({
            "deep/a.rs": f"ok\n// {NAME} VI\n", "x.bin": NAME.encode() + b"x " * 9000 + b"\0", "Cargo.lock": NAME,
            "empty": "", "b c/ü.txt": "fine", f"{NAME}.txt": "fine",
        })
        self.assertTrue(scan.complete)
        self.assertEqual(scan.locations, ["deep/a.rs:2", f"{NAME}.txt"])
        self.assertEqual(scan.files.text("b c/ü.txt"), "fine")
        self.assertEqual({f.path: f.size for f in listing}["deep/a.rs"], len(f"ok\n// {NAME} VI\n"))

    async def test_unread_files_are_not_called_clean(self) -> None:
        repo, listing, _ = await self.scan({"a.rs": "fine", "b.rs": "fine"})
        with mock.patch.object(name_scan, "MAX_TEXT_BYTES", 3):
            self.assertFalse((await name_scan.scan_repository(repo, listing)).complete)
        gone = git_source.RepoFile("c.rs", "0" * 40, 1)
        self.assertFalse((await name_scan.scan_repository(repo, [*listing, gone])).complete)

    async def test_commits_are_found_by_branch_tag_and_id(self) -> None:
        first = self.hosts.commit("h/o/r", {"a.rs": "1"})
        self.hosts.git("h/o/r", "tag", "-a", "v1", "-m", "v1")
        second = self.hosts.commit("h/o/r", {"a.rs": "2"})
        url = "https://h/o/r.git"
        for ref, commit in (("", second), ("main", second), ("v1", first), (first, first), ("nope", "")):
            self.assertEqual(await git_source.find_commit(url, ref), commit)
        repo = git_source.GitRepo(url)
        self.addCleanup(repo.close)
        self.assertEqual(await repo.fetch(second), second)
        self.assertEqual(await repo.older_versions(second), ["refs/tags/v1"])
        with self.assertRaises(git_source.GitError):
            await git_source.find_commit("https://h/o/gone.git")

    async def test_too_large_or_slow_downloads_stop(self) -> None:
        self.hosts.commit("h/o/r", {"a.rs": "1"})
        with self.assertRaisesRegex(git_source.GitError, "longer than"):
            await git_source._git("-c", "alias.wait=!sleep 30", "wait", seconds=0)


class SnapshotTests(unittest.IsolatedAsyncioTestCase):
    async def test_blocked_anchor_gives_the_live_figure(self) -> None:
        hosts = LocalHosts(self)
        ref = "let alpha = compute(1);\nlet beta = compute(2);\nlet beta = compute(2);\nlarp_call(alpha);\n"
        target = "let alpha = compute(1);\nlet beta = compute(2);\nlet other = 12345;\nvodka_call(alpha);\n"
        hosts.commit("github.com/own/er", {"a.rs": ref})
        repo = git_source.GitRepo("https://github.com/x/y.git")
        self.addCleanup(repo.close)
        files = await repo.files(await repo.fetch(hosts.commit("github.com/x/y", {"a.rs": target})))
        blobs = [(f.path, f.sha, f.size) for f in files]

        async def figure() -> tuple[object, float]:
            validator = PublicRepoValidator()
            anchor = await validator._load_anchor("own/er", await validator._anchor_head("own/er"))
            matches, _ = await validator._compute_line_verified_overlap(repo, "x/y", blobs, {"V": ("own/er", anchor)})
            return anchor.source, matches[0][4]

        source, live = await figure()
        self.assertIsInstance(source, git_source.GitRepo)
        with tempfile.TemporaryDirectory() as tmp, mock.patch.object(anchor_snapshot, "SNAPSHOT_DIR", Path(tmp)):
            clone = hosts.root / "github.com/own/er.git"
            anchor_snapshot.build(str(clone), "Own/Er")
            clone.rename(clone.with_name("gone"))
            source, saved = await figure()
        self.assertIsInstance(source, anchor_snapshot.AnchorSnapshot)
        self.assertAlmostEqual(live, saved)
        self.assertAlmostEqual(live, 100 * line_overlap_ratio(target, ref))
        self.assertAlmostEqual(live, 75.0)

    async def test_copy_of_an_older_version_is_recognised(self) -> None:
        hosts = LocalHosts(self)
        old = {f"f{n}.rs": f"let value_{n} = {n};\n" for n in range(25)}
        hosts.commit("github.com/own/er", old, "release 1.0")
        hosts.commit("github.com/own/er", {path: text.replace("value", "changed") for path, text in old.items()})
        repo = git_source.GitRepo("https://github.com/x/y.git")
        self.addCleanup(repo.close)
        files = await repo.files(await repo.fetch(hosts.commit("github.com/x/y", old)))
        validator = PublicRepoValidator()
        anchor = await validator._load_anchor("own/er", await validator._anchor_head("own/er"))
        matches, novel = await validator._compute_line_verified_overlap(
            repo, "x/y", [(f.path, f.sha, f.size) for f in files], {"V": ("own/er", anchor)})
        self.assertEqual((matches[0][4], novel), (100.0, 0.0))


if __name__ == "__main__":
    unittest.main()
