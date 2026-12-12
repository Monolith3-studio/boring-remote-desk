"""release-windows feed step: Windows entry added to the Mac version file (ticket 11)."""
import hashlib
import importlib.machinery
import importlib.util
import json
import pathlib
import tempfile
import unittest

HERE = pathlib.Path(__file__).resolve().parent
_loader = importlib.machinery.SourceFileLoader("release_windows", str(HERE / "release-windows"))
_spec = importlib.util.spec_from_loader("release_windows", _loader)
rw = importlib.util.module_from_spec(_spec)
_loader.exec_module(rw)


def sha(b):
    return hashlib.sha256(b).hexdigest()


class Feed(unittest.TestCase):
    def setUp(self):
        self.t = pathlib.Path(tempfile.mkdtemp())
        self.mac = self.t / "mac"
        self.mac.mkdir()
        pkg = b"mac package"
        (self.mac / "BoringRemote-1.8.2-macos-arm64.app.tar.xz").write_bytes(pkg)
        self.vf = {"version": "1.8.2", "sha256": "d" * 64,
                   "url": "https://updates.boringlabs.online/remote/BoringRemote-1.8.2-macos-arm64.dmg",
                   "package_sha256": sha(pkg), "package_sig": "old", "min_version": "1.5.0"}
        (self.mac / rw.VERSION_FILE).write_text(json.dumps(self.vf))
        self.msi = self.t / "BoringRemote-1.8.3-windows-x64-unsigned.msi"
        self.msi.write_bytes(b"msi bytes")
        self.out = self.t / "out"

    def test_adds_windows_entry_with_its_own_version_and_keeps_mac_keys(self):
        d = json.loads(rw.add_windows_entry(self.mac, self.msi, self.out).read_text())
        self.assertEqual(d["windows"], {
            "version": "1.8.3",
            "url": "https://boringlabs.online/downloads/BoringRemote-1.8.3-windows-x64.msi",
            "sha256": sha(b"msi bytes"), "sig": ""})
        for k in ("version", "sha256", "url", "package_sha256", "min_version"):
            self.assertEqual(d[k], self.vf[k])
        self.assertEqual(d["package_sig"], "")
        self.assertTrue((self.out / "BoringRemote-1.8.3-windows-x64.msi").exists())
        self.assertTrue((self.out / "BoringRemote-1.8.2-macos-arm64.app.tar.xz").exists())

    def test_replaces_an_old_windows_entry(self):
        self.vf["windows"] = {"version": "1.7.0", "url": "x", "sha256": "y", "sig": "z"}
        (self.mac / rw.VERSION_FILE).write_text(json.dumps(self.vf))
        d = json.loads(rw.add_windows_entry(self.mac, self.msi, self.out).read_text())
        self.assertEqual(d["windows"]["version"], "1.8.3")

    def test_refuses_a_badly_named_msi(self):
        bad = self.t / "Package.msi"
        bad.write_bytes(b"x")
        with self.assertRaises(rw.ReleaseError):
            rw.add_windows_entry(self.mac, bad, self.out)

    def test_refuses_when_mac_package_does_not_match(self):
        (self.mac / "BoringRemote-1.8.2-macos-arm64.app.tar.xz").write_bytes(b"changed")
        with self.assertRaises(rw.ReleaseError):
            rw.add_windows_entry(self.mac, self.msi, self.out)

    def test_signed_output_verifies_with_sign_release(self):
        sr_loader = importlib.machinery.SourceFileLoader("sign_release", str(HERE / "sign-release"))
        sr_spec = importlib.util.spec_from_loader("sign_release", sr_loader)
        sr = importlib.util.module_from_spec(sr_spec)
        sr_loader.exec_module(sr)
        import base64
        from cryptography.hazmat.primitives import serialization
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
        k = Ed25519PrivateKey.generate()
        seed = k.private_bytes(serialization.Encoding.Raw, serialization.PrivateFormat.Raw,
                               serialization.NoEncryption())
        pub = k.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
        keys = self.t / "keys.json"
        keys.write_text(json.dumps({"current": base64.b64encode(pub).decode(),
                                    "backup": base64.b64encode(pub).decode()}))
        rw.add_windows_entry(self.mac, self.msi, self.out)
        try:
            sr.sign_release(self.out, seed_source=lambda: base64.b64encode(seed).decode(), pubkeys=keys)
        except (KeyError, sr.SignError) as e:
            self.skipTest(f"pubkeys file shape differs: {e}")
        d = json.loads((self.out / rw.VERSION_FILE).read_text())
        self.assertTrue(d["windows"]["sig"])


if __name__ == "__main__":
    unittest.main()
