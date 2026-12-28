"""Tests for apk_compare.py: python3 tools/hooks/test_apk_compare.py"""
import io
import os
import shutil
import struct
import subprocess
import sys
import tempfile
import unittest
import zipfile

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import apk_compare as ac  # noqa: E402


def apk(files=(("classes.dex", b"code" * 100), ("res/x", b"y")), comment=b""):
    out = io.BytesIO()
    with zipfile.ZipFile(out, "w") as z:
        z.comment = comment
        for name, data in files:
            z.writestr(zipfile.ZipInfo(name), data)
    return out.getvalue()


def block(pairs=((ac.V2, b"sig"), (ac.PADDING, b"\0" * 8))):
    body = b"".join(struct.pack("<QI", len(v) + 4, k) + v for k, v in pairs)
    size = struct.pack("<Q", len(body) + 24)
    return size + body + size + ac.MAGIC


def sign(unsigned, sig=None, gap=0):
    """What a signer does: the block goes before the list of files, and the end record's offset moves past it."""
    cd, end = ac.parts(unsigned)
    add = b"\0" * gap + (block() if sig is None else sig)
    tail = bytearray(unsigned[end:])
    struct.pack_into("<I", tail, 16, cd + len(add))
    return unsigned[:cd] + add + unsigned[cd:end] + bytes(tail)


def flip(data, at):
    return data[:at] + bytes([data[at] ^ 1]) + data[at + 1:]


class Compare(unittest.TestCase):
    def setUp(self):
        self.u = apk()
        self.cd, self.end = ac.parts(self.u)

    def refuses(self, why, signed, unsigned=None):
        with self.assertRaisesRegex(ac.Different, why):
            ac.compare(signed, self.u if unsigned is None else unsigned)

    def test_signed_copy_passes(self):
        for gap in (0, 1, 4095):
            ac.compare(sign(self.u, gap=gap), self.u)

    def test_a_changed_byte_in_a_file(self):
        self.refuses("files inside differ", flip(sign(self.u), 50))

    def test_another_app_signed(self):
        self.refuses("files inside differ", sign(apk((("classes.dex", b"evil" * 100), ("res/x", b"y")))))

    def test_a_file_added_after_the_others(self):
        self.refuses("more than padding", sign(self.u, sig=b"PK\x03\x04extra" + block()))

    def test_too_much_padding(self):
        self.refuses("more than padding", sign(self.u, gap=4096))

    def test_no_signature(self):
        self.refuses("no signing block", self.u)

    def test_something_else_in_the_block(self):
        self.refuses("something other than", sign(self.u, block(((ac.V2, b"sig"), (0x1234, b"payload")))))

    def test_data_hidden_in_the_padding(self):
        self.refuses("padding is not empty", sign(self.u, block(((ac.V2, b"sig"), (ac.PADDING, b"\0payload")))))

    def test_no_v2_signature(self):
        self.refuses("something other than", sign(self.u, block(((ac.PADDING, b""),))))

    def test_two_v2_signatures(self):
        self.refuses("something other than", sign(self.u, block(((ac.V2, b"a"), (ac.V2, b"b")))))

    def test_block_sizes_differ(self):
        self.refuses("two sizes differ", sign(self.u, flip(block(), 0)))

    def test_entry_longer_than_the_block(self):
        self.refuses("cut short", sign(self.u, flip(block(), 13)))

    def test_changed_list_of_files(self):
        s = sign(self.u)
        self.refuses("list of files differs", flip(s, ac.parts(s)[0] + 16))

    def test_changed_end_record(self):
        s = sign(self.u)
        self.refuses("end record differs", flip(s, ac.parts(s)[1] + 4))

    def test_bytes_appended(self):
        self.refuses("after the ZIP end record", sign(self.u) + b"x")

    def test_unsigned_already_signed(self):
        self.refuses("already has a signing block", sign(sign(self.u)), sign(self.u))

    def test_unsigned_with_signature_files(self):
        u = apk((("META-INF/CERT.RSA", b"k"),))
        self.refuses("already has signature files", sign(u), u)

    def test_command_line(self):
        with tempfile.TemporaryDirectory() as d:
            for name, data in (("u", self.u), ("s", sign(self.u)), ("bad", flip(sign(self.u), 50)), ("junk", b"junk")):
                with open(os.path.join(d, name), "wb") as f:
                    f.write(data)
            run = lambda s: subprocess.run([sys.executable, "-I", os.path.join(HERE, "apk_compare.py"), os.path.join(d, s),
                                            os.path.join(d, "u")], capture_output=True).returncode
            self.assertEqual([run("s"), run("bad"), run("junk"), run("missing")], [0, 1, 1, 1])


def tool(name):
    """apksigner or keytool: from BUILD_TOOLS, JAVA_HOME, PATH or the usual Android folders."""
    jbr = "/Applications/Android Studio.app/Contents/jbr/Contents/Home"
    dirs = [os.environ.get("BUILD_TOOLS", ""), os.path.join(os.environ.get("JAVA_HOME", jbr), "bin")]
    for sdk in (os.environ.get("ANDROID_HOME"), os.path.expanduser("~/Library/Android/sdk")):
        root = os.path.join(sdk or "/nonexistent", "build-tools")
        dirs += [os.path.join(root, v) for v in sorted(os.listdir(root), reverse=True)] if os.path.isdir(root) else []
    return shutil.which(name, path=os.pathsep.join([d for d in dirs if d])) or shutil.which(name)


class RealSigner(unittest.TestCase):
    """The real apksigner with a key made for this test only and deleted with it."""

    def test_apksigner_output_passes(self):
        signer, keytool = tool("apksigner"), tool("keytool")
        if not signer or not keytool:
            self.skipTest("needs apksigner and a JDK")
        env = dict(os.environ, PATH=os.path.dirname(keytool) + os.pathsep + os.environ["PATH"],
                   JAVA_HOME=os.path.dirname(os.path.dirname(keytool)))
        with tempfile.TemporaryDirectory() as d:
            ks, u, s = (os.path.join(d, n) for n in ("throwaway.p12", "u.apk", "s.apk"))
            with open(u, "wb") as f:
                f.write(apk((("classes.dex", os.urandom(9000)), ("lib/arm64-v8a/libx.so", os.urandom(5000)))))
            subprocess.run([keytool, "-genkeypair", "-keystore", ks, "-storepass", "throwaway", "-alias", "t", "-keyalg",
                            "RSA", "-keysize", "2048", "-validity", "1", "-dname", "CN=test"], check=True, capture_output=True)
            subprocess.run([signer, "sign", "--ks", ks, "--ks-pass", "pass:throwaway", "--min-sdk-version", "33",
                            "--v1-signing-enabled", "false", "--v2-signing-enabled", "true", "--v3-signing-enabled",
                            "false", "--v4-signing-enabled", "false", "--alignment-preserved", "true", "--out", s, u],
                           check=True, capture_output=True, env=env)
            with open(s, "rb") as f, open(u, "rb") as g:
                ac.compare(f.read(), g.read())


if __name__ == "__main__":
    unittest.main()
