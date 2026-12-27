"""Tests for build-libbox.sh and the installed libbox.aar (no rebuild):
python3 tools/hooks/test_build_libbox.py"""
import hashlib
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

    def test_hysteria2_is_built_in(self):
        with open(SCRIPT) as script:
            tags = next(line for line in script if line.startswith("TAGS=")).strip().split("=", 1)[1].split(",")
        self.assertIn("with_quic", tags)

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
        # NetBird's generated protocol files, as far as the script's rename reads them.
        self.proto = os.path.join(t, "work/netbird/client/proto")
        os.makedirs(self.proto)
        self.fresh_netbird()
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
            ' *netbird*rev-parse*) echo 238c80ebf915cd3492dd06eac0d2db18592d8590 ;;\n'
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
            ' list) [ "$GOOS" = android ] && [ -n "$STUB_PHONE_ONLY" ] && echo "$STUB_PHONE_ONLY"; echo v1.0.0 ;;\n'
            ' mod) case "$2" in download) printf \'{"Dir": "%%s"}\\n\' \'%s\' ;; verify) exit "${STUB_VERIFY_EXIT:-0}" ;; edit) : ;; esac ;;\n'
            ' test) [ -n "$STUB_TEST_OUT" ] && cat "$STUB_TEST_OUT"; exit "${STUB_TEST_EXIT:-0}" ;;\n'
            'esac\n' % (self.log, self.module))
        # The Android tools the script insists on.
        self.ndk = os.path.join(t, "ndk")
        os.makedirs(self.ndk)
        self.ndk_version("28.2.13676358")
        self.sdk = os.path.join(t, "sdk")
        for platform in ("android-35", "android-36", "android-37.0"):
            os.makedirs(os.path.join(self.sdk, "platforms", platform))
        self.jdk = os.path.join(t, "jdk")
        os.makedirs(os.path.join(self.jdk, "bin"))
        exe(os.path.join(self.jdk, "bin/javac"), 'echo "javac ${STUB_JAVAC:-21.0.8}"\n')
        self.stale = os.path.join(t, "stale")  # a custom GOBIN and a GOPATH/bin with old helpers
        os.makedirs(self.stale)
        for h in ("gomobile", "gobind"):
            exe(os.path.join(self.stale, h), 'echo "stale" > "%s"; exit 1\n' % self.log)
            shutil.copy(os.path.join(self.stale, h), os.path.join(self.bin, h))

    def tearDown(self):
        self.tmp.cleanup()

    def fresh_netbird(self):
        """The real script resets this checkout on every run; the git stub can't."""
        with open(os.path.join(self.proto, "daemon.pb.go"), "w") as f:
            f.write('"\\fdaemon.proto\\x12\\x06daemon\\x1a .daemon.LogLevel"\n')
        with open(os.path.join(self.proto, "daemon_grpc.pb.go"), "w") as f:
            f.write('"/daemon.DaemonService/Up" "daemon.DaemonService"\n')

    def ndk_version(self, version):
        with open(os.path.join(self.ndk, "source.properties"), "w") as f:
            f.write("Pkg.Desc = Android NDK\nPkg.Revision = %s\n" % version)

    def run_script(self, *args, **env):
        e = dict(os.environ, PATH=self.bin + ":" + os.environ["PATH"], WORK=self.work, GOPATH=self.stale,
                 ANDROID_HOME=self.sdk, ANDROID_NDK_HOME=self.ndk, JAVA_HOME=self.jdk, **env)
        return subprocess.run(["bash", self.script, *args], env=e, capture_output=True, text=True)

    def test_other_android_tools_stop_before_bind(self):
        self.assertIn("is not a JDK 21", self.run_script(STUB_JAVAC="25.0.5").stdout)
        self.fresh_netbird()
        os.makedirs(os.path.join(self.sdk, "platforms/android-38"))
        self.assertIn("android-36 must be the highest", self.run_script().stdout)
        self.fresh_netbird()
        self.ndk_version("27.3.13750724")
        self.assertIn("is not NDK 28.2.13676358", self.run_script().stdout)
        self.assertFalse(os.path.exists(self.log), "bind must not run")

    def test_an_unknown_option_is_refused(self):
        for args in (["--chek"], [""], ["", "--check"], ["--check", "x"]):
            r = self.run_script(*args)
            self.assertNotEqual(r.returncode, 0)
            self.assertIn("usage", r.stdout)
        self.assertFalse(os.path.exists(self.log), "bind must not run")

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

    def finish_build(self, info, *args, committed="0" * 64):
        """Run the script to the end with a bind that yields an engine described by info; returns the installed AAR.
        committed is the checksum the repo holds beforehand."""
        t = self.tmp.name
        ndk = os.path.join(self.ndk, "toolchains/llvm/prebuilt/host/bin")
        os.makedirs(ndk, exist_ok=True)
        exe(os.path.join(ndk, "llvm-objcopy"), "exit 0\n")
        os.makedirs(os.path.join(t, "repo/app/libs"), exist_ok=True)
        self.sum = os.path.join(t, "repo/app/libs/libbox.aar.sha256")
        with open(self.sum, "w") as f:
            f.write(committed + "  libbox.aar\n")
        exe(os.path.join(t, "repo/tools/notices.sh"), "exit 0\n")
        installed = os.path.join(t, "repo/app/libs/libbox.aar")
        with open(installed, "w") as f:
            f.write("previous engine")
        bound, engine = os.path.join(t, "bound.aar"), os.path.join(t, "engine.txt")
        with zipfile.ZipFile(bound, "w") as z:
            z.writestr(zipfile.ZipInfo("jni/arm64-v8a/libbox.so"), "engine")  # no clock in it
        with open(engine, "w") as f:
            f.write(info)
        r = self.run_script(*args, STUB_AAR=bound, STUB_ENGINE=engine)
        with open(installed, "rb") as f:
            return r, f.read()

    def test_engine_with_the_pinned_releases_is_installed(self):
        r, installed = self.finish_build(build_info(*pins()))
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertTrue(installed.startswith(b"PK"))

    def committed(self):
        with open(self.sum) as f:
            return f.read().split()[0]

    def test_a_plain_build_writes_the_checksum(self):
        r, installed = self.finish_build(build_info(*pins()))
        self.assertEqual(self.committed(), hashlib.sha256(installed).hexdigest(), r.stdout + r.stderr)

    def test_check_refuses_another_engine_and_keeps_the_checksum(self):
        r, installed = self.finish_build(build_info(*pins()), "--check")
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("is not the committed one", r.stdout)
        self.assertEqual(installed, b"previous engine")
        self.assertEqual(self.committed(), "0" * 64)

    def test_check_installs_the_committed_engine(self):
        self.finish_build(build_info(*pins()))
        want = self.committed()
        self.fresh_netbird()
        r, installed = self.finish_build(build_info(*pins()), "--check", committed=want + " kept")
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertEqual(hashlib.sha256(installed).hexdigest(), want)
        with open(self.sum) as f:
            self.assertIn("kept", f.read(), "the checksum file must not be written")

    def test_check_without_a_committed_checksum_stops_first(self):
        r, installed = self.finish_build(build_info(*pins()), "--check", committed="")
        self.assertIn("holds no checksum", r.stdout)
        self.assertEqual(installed, b"previous engine")
        self.assertFalse(os.path.exists(self.log), "bind must not run")

    def test_changed_sources_stop_before_bind(self):
        r = self.run_script(STUB_VERIFY_EXIT="1")
        self.assertNotEqual(r.returncode, 0)
        self.assertFalse(os.path.exists(self.log), "bind must not run")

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

    def test_netbird_protocol_package_is_renamed(self):
        self.run_script()
        with open(os.path.join(self.proto, "daemon.pb.go")) as f:
            self.assertEqual(f.read(), '"\\fdaemon.proto\\x12\\x06netbrd\\x1a .netbrd.LogLevel"\n')
        with open(os.path.join(self.proto, "daemon_grpc.pb.go")) as f:
            self.assertEqual(f.read(), '"/netbrd.DaemonService/Up" "netbrd.DaemonService"\n')

    def test_an_unreadable_protocol_file_stops_the_build(self):
        with open(os.path.join(self.proto, "daemon.pb.go"), "w") as f:
            f.write("something else\n")
        r = self.run_script()
        self.assertIn("check the rename of its package", r.stderr)
        self.assertFalse(os.path.exists(self.log), "bind must not run")

    def test_no_protobuf_clash_is_allowed(self):
        with open(SCRIPT) as script:
            self.assertNotIn("conflictPolicy", script.read())
        self.run_script()
        self.assertTrue(os.path.exists(self.log), "bind must run")

    def test_a_panic_at_init_stops_before_bind(self):
        p = os.path.join(self.tmp.name, "test.out")
        with open(p, "w") as f:
            f.write('panic: proto: file "daemon/started_service.proto" has a name conflict\nFAIL\n')
        r = self.run_script(STUB_TEST_OUT=p, STUB_TEST_EXIT="1")
        self.assertIn("engine init failed", r.stdout)
        self.assertFalse(os.path.exists(self.log), "bind must not run")

    def test_a_protocol_file_of_androids_alone_stops_before_bind(self):
        r = self.run_script(STUB_PHONE_ONLY="example.com/only/only.pb.go")
        self.assertIn("only Android's build holds", r.stdout)
        self.assertFalse(os.path.exists(self.log), "bind must not run")


if __name__ == "__main__":
    unittest.main()
