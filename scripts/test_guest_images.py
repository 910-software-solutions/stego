#!/usr/bin/env python3
"""Check that check-guest-images.py passes on this repository and finds an image that no list holds.

The script itself runs only in the workflow of the CI image, after a merge, and not for a change of a Go file. Two
images of the file tests so came to main in no list, and the workflow failed there
(work item 01a2d260-783c-7d0f-9277-a5bebe5cd6df). This test runs with the Python tests, before each merge."""

import contextlib
import importlib.util
import io
from pathlib import Path
import subprocess
import tempfile
import unittest

spec = importlib.util.spec_from_file_location("guest_images", Path(__file__).with_name("check-guest-images.py"))
guest_images = importlib.util.module_from_spec(spec)
spec.loader.exec_module(guest_images)


def image(name, seed):
    return f"docker.io/example/{name}@sha256:{seed * 32}"


class GuestImages(unittest.TestCase):
    def check(self, root):
        """The exit code of the script on the repository root, and what it prints."""
        before, output = guest_images.ROOT, io.StringIO()
        guest_images.ROOT = root
        try:
            with contextlib.redirect_stdout(output):
                return guest_images.main(), output.getvalue()
        finally:
            guest_images.ROOT = before

    def test_each_image_of_the_repository_is_in_a_list(self):
        with self.subTest("ST-ASR-UC02-R13-T08 each pinned image is in a list: the images of the repository"):
            code, output = self.check(guest_images.ROOT)
            self.assertEqual(code, 0, output)

    def test_an_image_in_no_list_is_found(self):
        with self.subTest("ST-ASR-UC02-R13-T08 each pinned image is in a list: an image in no list is found"), \
                tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            (root / "ci").mkdir()
            (root / "ci/guest-images.txt").write_text(f"# preloaded\n{image('loaded', 'a1')}\n", encoding="utf-8")
            (root / "ci/guest-images-deferred.txt").write_text(f"no check starts it | {image('later', 'b2')}\n", encoding="utf-8")
            source = root / "server_test.go"
            source.write_text(f'var a, b = "{image("loaded", "a1")}", "{image("later", "b2")}"\n', encoding="utf-8")
            subprocess.run(["git", "init", "-q"], cwd=root, check=True)
            subprocess.run(["git", "add", "."], cwd=root, check=True)
            code, output = self.check(root)
            self.assertEqual(code, 0, output)
            source.write_text(source.read_text(encoding="utf-8") + f'var c = "{image("new", "c3")}"\n', encoding="utf-8")
            code, output = self.check(root)
            self.assertEqual(code, 1)
            self.assertIn(f"server_test.go: {image('new', 'c3')}", output)
            self.assertNotIn("loaded", output.split("defers:")[1])


if __name__ == "__main__":
    unittest.main()
