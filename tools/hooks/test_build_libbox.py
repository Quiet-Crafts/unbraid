"""Tests for build-libbox.sh and the installed libbox.aar (no rebuild):
python3 tools/hooks/test_build_libbox.py"""
import os
import shutil
import stat
import subprocess
import tempfile
import unittest
import zipfile

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
SCRIPT = os.path.join(ROOT, "tools/build-libbox.sh")
GO_DEFAULTS = "multipathtcp=0,tlssha1=1,madvdontneed=1"


class GoDefaults(unittest.TestCase):
    def test_linker_defaults(self):
        with open(SCRIPT) as script:
            flags = next(line for line in script if line.lstrip().startswith("-ldflags "))
        self.assertIn("-X runtime.godebugDefault=" + GO_DEFAULTS + " ", flags)

    def test_tailnet_list_is_not_stored(self):
        with open(SCRIPT) as script:
            tags = next(line for line in script if line.lstrip().startswith("-tags ")).split()[1].split(",")
        self.assertIn("ts_omit_cachenetmap", tags)

    def test_installed_defaults(self):
        with zipfile.ZipFile(os.path.join(ROOT, "app/libs/libbox.aar")) as aar:
            native = aar.read("jni/arm64-v8a/libbox.so")
        # Match the standalone Go string, not a copy of the linker command in build metadata.
        self.assertTrue(b"\0" + GO_DEFAULTS.encode() + b"\0" in native,
                        "Rebuild libbox.aar with Go defaults " + GO_DEFAULTS)


def exe(path, body):
    with open(path, "w") as f:
        f.write("#!/bin/bash\n" + body)
    os.chmod(path, os.stat(path).st_mode | stat.S_IEXEC)


class Helpers(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        t = self.tmp.name
        os.makedirs(os.path.join(t, "repo/tools"))
        shutil.copy(SCRIPT, os.path.join(t, "repo/tools"))
        self.script = os.path.join(t, "repo/tools/build-libbox.sh")
        with open(self.script) as f:  # the stub checkout is already at the pin the script pins
            self.pin = next(line.split("=", 1)[1].strip() for line in f if line.startswith("PIN="))
        # patch_dependency applies $ROOT/tools/<name>-*.patch, so the fake repo needs one per module.
        for name in ("sing-tun", "gvisor", "wireguard-go", "tailscale"):
            open(os.path.join(t, "repo/tools", name + "-stub.patch"), "w").close()
        # The module source `go mod download -json` reports and patch_dependency copies.
        self.module = os.path.join(t, "module")
        os.makedirs(self.module)
        open(os.path.join(self.module, "go.mod"), "w").close()
        self.work = os.path.join(t, "work")
        os.makedirs(os.path.join(self.work, "sing-box"))
        self.log = os.path.join(t, "bind.log")
        self.bin = os.path.join(t, "bin")  # first on PATH, holds go and git stubs and stale helpers
        os.makedirs(self.bin)
        # git: pretend the checkout is already at the pin, and apply every patch.
        exe(os.path.join(self.bin, "git"),
            '[ "$1" = rev-parse ] && echo %s\nexit 0\n' % self.pin)
        # go: `install` writes helpers into $GOBIN, `version -m` reports STUB_VERSION for them, `list` and
        # `mod download -json` give patch_dependency a module source to copy, `mod edit` is recorded elsewhere.
        exe(os.path.join(self.bin, "go"),
            'case "$1" in\n'
            ' install) for h in gomobile gobind; do\n'
            '   printf \'#!/bin/bash\\n[ "$1" = bind ] && { echo "gomobile=$0 gobind=$(command -v gobind)" > "%s"; exit 1; }\\n\' > "$GOBIN/$h"\n'
            '   chmod +x "$GOBIN/$h"; done ;;\n'
            ' version) printf "\\tmod\\tgithub.com/sagernet/gomobile\\t%%s\\th1:x\\n" "${STUB_VERSION:-v0.1.13}" ;;\n'
            ' list) echo v1.0.0 ;;\n'
            ' mod) case "$2" in download) printf \'{"Dir": "%%s"}\\n\' \'%s\' ;; edit) : ;; esac ;;\n'
            'esac\n' % (self.log, self.module))
        self.stale = os.path.join(t, "stale")  # a custom GOBIN and a GOPATH/bin with old helpers
        os.makedirs(self.stale)
        for h in ("gomobile", "gobind"):
            exe(os.path.join(self.stale, h), 'echo "stale" > "%s"; exit 1\n' % self.log)
            shutil.copy(os.path.join(self.stale, h), os.path.join(self.bin, h))

    def tearDown(self):
        self.tmp.cleanup()

    def run_script(self, **env):
        e = dict(os.environ, PATH=self.bin + ":" + os.environ["PATH"], WORK=self.work, GOPATH=self.stale, **env)
        return subprocess.run(["bash", self.script], env=e, capture_output=True, text=True)

    def test_private_helpers_are_used(self):
        r = self.run_script(GOBIN=self.stale)
        self.assertNotEqual(r.returncode, 0)  # the stub bind fails on purpose
        used = open(self.log).read().strip()
        priv = os.path.join(self.work, "bin")
        self.assertEqual(used, "gomobile=%s/gomobile gobind=%s/gobind" % (priv, priv))

    def test_wrong_helper_version_stops_before_bind(self):
        r = self.run_script(STUB_VERSION="v0.1.12")
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("is not v0.1.13", r.stdout)
        self.assertFalse(os.path.exists(self.log), "bind must not run")


if __name__ == "__main__":
    unittest.main()
