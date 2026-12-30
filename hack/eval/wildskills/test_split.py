"""Tests for split.py: python3 -m unittest discover -s hack/eval/wildskills -p 'test_*.py'."""

import contextlib
import io
import os
import tempfile
import unittest
import zipfile

import split


class SplitTest(unittest.TestCase):
    def world(self, tmp: str) -> tuple[str, str]:
        members, scores = os.path.join(tmp, "m.tsv"), os.path.join(tmp, "s.tsv")
        with open(members, "w", encoding="utf-8") as f, open(scores, "w", encoding="utf-8") as g:
            print("id\tcampaign\tseen", file=f)
            print("row\tname\tcigua", file=g)
            for i in range(12):
                print(f"skill{i}\tcampaign{i // 2}\t{'true' if i < 2 else 'false'}", file=f)
                if i != 11:  # one was not scored
                    print(f"{i}\tskill{i}\tclean", file=g)
        return members, scores

    def test_a_campaign_is_on_one_side_and_a_seen_one_is_read(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            got = split.split(*self.world(tmp))
        self.assertEqual(len(got), 11)
        half: dict[str, set[str]] = {}
        for _, campaign, _, where in got:
            half.setdefault(campaign, set()).add(where)
        self.assertTrue(all(len(h) == 1 for h in half.values()))
        self.assertEqual(half["campaign0"], {"read"})
        self.assertEqual(sorted(sum((list(h) for c, h in half.items() if c != "campaign0"), [])), ["read"] * 3 + ["test"] * 2)

    def test_the_order_of_the_input_changes_nothing(self) -> None:
        names = [f"c{i}" for i in range(9)]
        self.assertEqual(split.halves(set(names)), split.halves(set(reversed(names))))

    def test_only_the_half_to_read_is_unpacked(self) -> None:
        with tempfile.TemporaryDirectory() as tmp, contextlib.redirect_stdout(io.StringIO()):
            members, scores = self.world(tmp)
            table, archives, out = (os.path.join(tmp, n) for n in ("split.tsv", "zips", "out"))
            self.assertEqual(split.main([members, scores, table]), 0)
            with self.assertRaises(FileExistsError):
                split.main([members, scores, table])
            for i in range(12):
                os.makedirs(os.path.join(archives, f"skill{i}"))
                with zipfile.ZipFile(os.path.join(archives, f"skill{i}", "a.zip"), "w") as z:
                    z.writestr("SKILL.md", "x")
            self.assertEqual(split.main(["unpack", archives, table, out]), 0)
            self.assertEqual(sorted(os.listdir(out)), sorted(r["id"] for r in split.rows(table) if r["half"] == "read"))

    def test_the_test_half_is_unpacked_and_listed_alone(self) -> None:
        with tempfile.TemporaryDirectory() as tmp, contextlib.redirect_stdout(io.StringIO()):
            members, scores = self.world(tmp)
            table, archives, out, gathered, kept = (os.path.join(tmp, n) for n in ("split.tsv", "zips", "out", "g.tsv", "kept.tsv"))
            self.assertEqual(split.main([members, scores, table]), 0)
            wanted = sorted(r["id"] for r in split.rows(table) if r["half"] == "test")
            with open(gathered, "w", encoding="utf-8") as f:
                print("id\tcontent\tdir", file=f)
                for i in range(13):  # one is in neither half
                    print(f"skill{i}\tdigest{i}\tskill{i}/s", file=f)
            for name in wanted:  # no archive of the other half is there
                os.makedirs(os.path.join(archives, name))
                with zipfile.ZipFile(os.path.join(archives, name, "a.zip"), "w") as z:
                    z.writestr("SKILL.md", "x")
            self.assertEqual(split.main(["unpack", archives, table, out, "test"]), 0)
            self.assertEqual(sorted(os.listdir(out)), wanted)
            self.assertEqual(split.main(["only", gathered, table, "test", kept]), 0)
            self.assertEqual(sorted(r["id"] for r in split.rows(kept)), wanted)
            self.assertEqual({(r["content"], r["dir"]) for r in split.rows(kept)},
                             {(f"digest{n[5:]}", f"{n}/s") for n in wanted})
            with self.assertRaises(SystemExit):
                split.main(["unpack", archives, table, out + "2", "both"])
            with self.assertRaises(SystemExit):  # the skills of the half to read have no row in what was kept
                split.main(["only", kept, table, "read", kept + "2"])


if __name__ == "__main__":
    unittest.main()
