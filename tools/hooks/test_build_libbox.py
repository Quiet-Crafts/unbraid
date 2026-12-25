"""Tests for build-libbox.sh and the installed libbox.aar (no rebuild):
python3 tools/hooks/test_build_libbox.py"""
import os
import re
import shutil
import stat
import subprocess
import tempfile
import unittest
import zipfile

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
SCRIPT = os.path.join(ROOT, "tools/build-libbox.sh")
GO_DEFAULTS = "multipathtcp=0,tlssha1=1,madvdontneed=1"


def pins():
    """The Go toolchain and the module releases build-libbox.sh pins."""
    with open(SCRIPT) as script:
        text = script.read()
    toolchain = re.search(r"GOTOOLCHAIN=(go[0-9.]+)", text).group(1)
    releases = re.search(r'^BUMPS="([^"]+)"', text, re.M).group(1).split()
    return toolchain, [r.split("@") for r in releases]


def build_info(toolchain, releases):
    """What `go version -m` prints for an engine built with them."""
    return "libbox.so: %s\n" % toolchain + "".join("\tdep\t%s\t%s\th1:x\n" % tuple(r) for r in releases)


class GoDefaults(unittest.TestCase):
    def test_linker_defaults(self):
        with open(SCRIPT) as script:
            flags = next(line for line in script if line.lstrip().startswith("-ldflags "))
        self.assertIn("-X runtime.godebugDefault=" + GO_DEFAULTS + " ", flags)

    def test_tailnet_list_is_not_stored(self):
        with open(SCRIPT) as script:
            tags = next(line for line in script if line.startswith("TAGS=")).strip().split("=", 1)[1].split(",")
        self.assertIn("ts_omit_cachenetmap", tags)

    def test_installed_defaults(self):
        with zipfile.ZipFile(os.path.join(ROOT, "app/libs/libbox.aar")) as aar:
            native = aar.read("jni/arm64-v8a/libbox.so")
        # Match the standalone Go string, not a copy of the linker command in build metadata.
        self.assertTrue(b"\0" + GO_DEFAULTS.encode() + b"\0" in native,
                        "Rebuild libbox.aar with Go defaults " + GO_DEFAULTS)

    def test_installed_releases(self):
        toolchain, releases = pins()
        with zipfile.ZipFile(os.path.join(ROOT, "app/libs/libbox.aar")) as aar:
            native = aar.read("jni/arm64-v8a/libbox.so")
        self.assertTrue(toolchain.encode() + b"\0" in native, "Rebuild libbox.aar with " + toolchain)
        for module, version in releases:
            self.assertTrue(("dep\t%s\t%s\t" % (module, version)).encode() in native,
                            "Rebuild libbox.aar with %s %s" % (module, version))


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
        # git: pretend the sing-box and netbird checkouts are already at their pins, and apply every patch.
        exe(os.path.join(self.bin, "git"),
            'case "$*" in\n'
            ' *netbird*rev-parse*) echo 499a86f4bc4795310ead5f06ecd5907e585acef4 ;;\n'
            ' rev-parse*) echo %s ;;\n'
            'esac\nexit 0\n' % self.pin)
        # go: `install` writes helpers into $GOBIN, `version -m` reports STUB_VERSION for them, `list` and
        # `mod download -json` give patch_dependency a module source to copy, `mod edit` is recorded elsewhere.
        exe(os.path.join(self.bin, "go"),
            'case "$1" in\n'
            ' install) for h in gomobile gobind; do\n'
            '   printf \'#!/bin/bash\\n[ "$1" = bind ] && { echo "gomobile=$0 gobind=$(command -v gobind)" > "%s"; [ -n "$STUB_AAR" ] && exec cp "$STUB_AAR" "$3"; exit 1; }\\n\' > "$GOBIN/$h"\n'
            '   chmod +x "$GOBIN/$h"; done ;;\n'
            ' version) case "$3" in */libbox.so) cat "$STUB_ENGINE" ;;\n'
            '   *) printf "\\tmod\\tgithub.com/sagernet/gomobile\\t%%s\\th1:x\\n" "${STUB_VERSION:-v0.1.13}" ;; esac ;;\n'
            ' list) echo v1.0.0 ;;\n'
            ' mod) case "$2" in download) printf \'{"Dir": "%%s"}\\n\' \'%s\' ;; edit) : ;; esac ;;\n'
            ' test) [ -n "$STUB_TEST_OUT" ] && cat "$STUB_TEST_OUT"; exit "${STUB_TEST_EXIT:-0}" ;;\n'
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

    def finish_build(self, info):
        """Run the script to the end with a bind that yields an engine described by info; returns the installed AAR."""
        t = self.tmp.name
        ndk = os.path.join(t, "ndk/toolchains/llvm/prebuilt/host/bin")
        os.makedirs(ndk)
        exe(os.path.join(ndk, "llvm-objcopy"), "exit 0\n")
        os.makedirs(os.path.join(t, "repo/app/libs"))
        exe(os.path.join(t, "repo/tools/notices.sh"), "exit 0\n")
        installed = os.path.join(t, "repo/app/libs/libbox.aar")
        with open(installed, "w") as f:
            f.write("previous engine")
        bound, engine = os.path.join(t, "bound.aar"), os.path.join(t, "engine.txt")
        with zipfile.ZipFile(bound, "w") as z:
            z.writestr("jni/arm64-v8a/libbox.so", "engine")
        with open(engine, "w") as f:
            f.write(info)
        r = self.run_script(ANDROID_NDK_HOME=os.path.join(t, "ndk"), STUB_AAR=bound, STUB_ENGINE=engine)
        with open(installed, "rb") as f:
            return r, f.read()

    def test_engine_with_the_pinned_releases_is_installed(self):
        r, installed = self.finish_build(build_info(*pins()))
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertTrue(installed.startswith(b"PK"))

    def test_engine_without_a_pinned_release_is_not_installed(self):
        toolchain, releases = pins()
        releases[-1][1] += "1"  # a longer version must not pass for the pinned one
        r, installed = self.finish_build(build_info(toolchain, releases))
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("libbox does not hold " + releases[-1][0], r.stdout)
        self.assertEqual(installed, b"previous engine")

    def test_engine_from_another_toolchain_is_not_installed(self):
        toolchain, releases = pins()
        r, installed = self.finish_build(build_info(toolchain + "1", releases))
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("libbox was not built with " + toolchain, r.stdout)
        self.assertEqual(installed, b"previous engine")

    # The engine's init check before the bind: what NetBird's and sing-box's daemon.proto clash on goes on; anything else stops.
    KNOWN = "".join(
        'WARNING: proto: file "daemon/started_service.proto" has a name conflict over daemon.%s\n'
        '\tpreviously from: "github.com/netbirdio/netbird/client/proto"\n'
        '\tcurrently from:  "github.com/sagernet/sing-box/daemon"\n'
        'See https://protobuf.dev/reference/go/faq#namespace-conflict\n\n' % n
        for n in ("LogLevel", "TRACE", "DEBUG", "INFO", "WARN", "ERROR", "FATAL", "PANIC")) + (
        'WARNING: proto: enum daemon.LogLevel is already registered\n'
        '\tpreviously from: "github.com/netbirdio/netbird/client/proto"\n'
        '\tcurrently from:  "github.com/sagernet/sing-box/daemon"\n'
        'ok  \tgithub.com/sagernet/sing-box/experimental/libbox\t0.6s [no tests to run]\n')

    def init_check(self, out, code=0):
        p = os.path.join(self.tmp.name, "test.out")
        with open(p, "w") as f:
            f.write(out)
        return self.run_script(STUB_TEST_OUT=p, STUB_TEST_EXIT=str(code))

    def test_known_clash_goes_on_to_bind(self):
        # protobuf-go writes a plain or a no-break space after "proto:", by a hash of the binary.
        for out in (self.KNOWN, self.KNOWN.replace("proto: ", "proto: ")):
            if os.path.exists(self.log):
                os.remove(self.log)
            r = self.init_check(out)
            self.assertNotIn("protobuf name clash", r.stdout)
            self.assertTrue(os.path.exists(self.log), "bind must run")

    def test_any_other_clash_stops_before_bind(self):
        for extra in ('WARNING: proto: file "daemon/started_service.proto" has a name conflict over daemon.Version\n',
                      'WARNING: proto: message daemon.Version is already registered\n',
                      'WARNING: proto: file "other.proto" has a name conflict over daemon.LogLevel\n',
                      '\tpreviously from: "example.com/other/proto"\n',
                      # a known name, but without the origin lines protobuf-go leaves out for an unknown package
                      'WARNING: proto: enum daemon.LogLevel is already registered\n',
                      # a known name from another pair of packages
                      'WARNING: proto: enum daemon.LogLevel is already registered\n'
                      '\tpreviously from: "example.com/other/proto"\n'
                      '\tcurrently from:  "github.com/sagernet/sing-box/daemon"\n'):
            r = self.init_check(self.KNOWN + extra)
            self.assertIn("a new protobuf name clash", r.stdout, extra)
            self.assertFalse(os.path.exists(self.log), "bind must not run")

    def test_a_panic_at_init_stops_before_bind(self):
        r = self.init_check('panic: proto: file "daemon/started_service.proto" has a name conflict\nFAIL\n', 1)
        self.assertIn("engine init failed", r.stdout)
        self.assertFalse(os.path.exists(self.log), "bind must not run")


if __name__ == "__main__":
    unittest.main()
