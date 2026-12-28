"""Tests for `release.sh` build, github and publish with stub gh, apksigner, aapt2: python3 tools/hooks/test_release_publish.py
RELEASE_SH points at the script when it is not in this checkout."""
import hashlib
import os
import re
import shutil
import stat
import subprocess
import tempfile
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
SCRIPT = os.environ.get("RELEASE_SH", os.path.join(ROOT, ".claude/skills/unbraid-release/scripts/release.sh"))
CERT = "42ba8e3d521cde47b7c3e69394ed9773910db3c0cddcba289cea5db43909f5eb"
V, CODE = "9.8.7", "321"


def exe(path, body):
    with open(path, "w") as f:
        f.write("#!/bin/bash\n" + body)
    os.chmod(path, os.stat(path).st_mode | stat.S_IEXEC)


@unittest.skipUnless(os.path.exists(SCRIPT), "release.sh is not part of the public repository")
class Release(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        t = self.tmp.name
        self.repo = os.path.join(t, "repo")
        scripts = os.path.join(self.repo, ".claude/skills/unbraid-release/scripts")
        cl = os.path.join(self.repo, ".claude/skills/unbraid-changelog/scripts")
        os.makedirs(scripts)
        os.makedirs(cl)
        shutil.copy(SCRIPT, scripts)
        self.script = os.path.join(scripts, "release.sh")
        open(os.path.join(cl, "changelog.py"), "w").write("")  # notes-check always passes
        os.makedirs(os.path.join(self.repo, "app"))
        self.gradle = os.path.join(self.repo, "app/build.gradle.kts")
        self.write_gradle(V, CODE)
        self.git("init", "-q", "-b", "main")
        self.git("config", "user.email", "t@example.com")
        self.git("config", "user.name", "t")
        self.git("config", "commit.gpgsign", "false")
        hooks = os.path.join(self.repo, "tools/hooks")
        os.makedirs(hooks)
        # Stands in for the real comparison, which has its own tests: signed = unsigned + "+signature".
        open(os.path.join(hooks, "apk_compare.py"), "w").write(
            "import sys\ns, u = (open(p, 'rb').read() for p in sys.argv[1:3])\nsys.exit(s != u + b'+signature')\n")
        exe(os.path.join(hooks, "pre-push"), "exit 0\n")
        self.git("config", "core.hooksPath", "tools/hooks")
        open(os.path.join(self.repo, ".gitignore"), "w").write("/dist/\n/.secrets/\n")
        self.git("add", "-A")
        self.git("commit", "-qm", "v")
        self.git("tag", "v" + V)
        self.origin = os.path.join(t, "origin.git")  # stands in for GitHub
        subprocess.run(["git", "init", "-q", "--bare", self.origin], check=True)
        self.git("remote", "add", "origin", self.origin)
        self.git("push", "-q", "origin", "main", "v" + V)
        parity = os.path.join(t, re.search(r"~/(\S+)/parity\.py", open(SCRIPT).read())[1])  # where the script looks for it
        os.makedirs(parity)
        open(os.path.join(parity, "parity.py"), "w").write("")  # the parity check always passes
        # Stubs: apksigner prints CERT_ENV, aapt2 prints the badging line, gh logs its calls.
        self.bin = os.path.join(t, "bin")
        self.bt = os.path.join(t, "bt")
        os.makedirs(self.bin)
        os.makedirs(self.bt)
        self.ghlog = os.path.join(t, "gh.log")
        exe(os.path.join(self.bin, "gh"), """echo "$@" >> "%s"
case "$1 $2" in
"run list") echo "${STUB_RUN-77}" ;;
"run download") while [ "$1" != --dir ]; do shift; done; printf 'real apk' > "$2/unbraid-unsigned.apk" ;;
"attestation verify") exit "${STUB_ATTEST:-0}" ;;
esac
""" % self.ghlog)
        self.signlog = os.path.join(t, "sign.log")
        exe(os.path.join(self.bt, "apksigner"), """if [ "$1" = sign ]; then
  { echo "$@"; echo "input:"; cat; } > "%s"
  while [ "$1" != --out ]; do shift; done
  printf '%%s%%s' "$(cat "$3")" "${STUB_SIGNATURE-+signature}" > "$2"
else echo "Signer #1 certificate SHA-256 digest: ${STUB_CERT}"; fi
""" % self.signlog)
        exe(os.path.join(self.bt, "aapt2"),
            'echo "package: name=\'${STUB_ID:-app.unbraid}\' versionCode=\'${STUB_CODE}\' versionName=\'${STUB_NAME}\' platformBuildVersionName=\'1\'"\n')
        self.d = os.path.join(self.repo, "dist", V)
        os.makedirs(self.d)
        self.apk = os.path.join(self.d, "unbraid-%s.apk" % V)
        self.stage(b"real apk+signature")
        open(os.path.join(self.d, "notes.md"), "w").write("notes\n")
        self.env = dict(os.environ, PATH=self.bin + ":" + os.environ["PATH"], BUILD_TOOLS=self.bt, HOME=t,
                        STUB_CERT=CERT, STUB_CODE=CODE, STUB_NAME=V)

    def tearDown(self):
        self.tmp.cleanup()

    def write_gradle(self, name, code):
        open(self.gradle, "w").write('android {\n  defaultConfig {\n    versionCode = %s\n    versionName = "%s"\n  }\n}\n' % (code, name))

    def git(self, *a):
        return subprocess.run(["git", *a], cwd=self.repo, check=True, capture_output=True).stdout.decode().strip()

    def stage(self, data):
        open(self.apk, "wb").write(data)
        h = hashlib.sha256(data).hexdigest()
        open(os.path.join(self.d, "SHA256SUMS"), "w").write("%s  unbraid-%s.apk\n" % (h, V))

    def publish(self, step="publish", **env):
        r = subprocess.run(["bash", self.script, step, V], cwd=self.repo, env=dict(self.env, **env), capture_output=True, text=True)
        return r, os.path.exists(self.ghlog) and "release create" in open(self.ghlog).read()

    def refuses(self, text, step="publish", **env):
        r, created = self.publish(step, **env)
        self.assertNotEqual(r.returncode, 0, r.stdout)
        self.assertIn(text, r.stderr)
        self.assertFalse(created, "gh release create must not run")

    def test_good_release_publishes(self):
        r, created = self.publish()
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertTrue(created)

    def test_substituted_apk(self):
        open(self.apk, "wb").write(b"swapped")
        self.refuses("SHA256SUMS does not match")

    def test_stale_checksum(self):
        open(os.path.join(self.d, "SHA256SUMS"), "w").write("%s  unbraid-%s.apk\n" % ("0" * 64, V))
        self.refuses("SHA256SUMS does not match")

    def test_annotated_tag_publishes(self):
        self.git("push", "-q", "origin", ":refs/tags/v" + V)
        self.git("tag", "-fam", "note", "v" + V)
        self.git("push", "-q", "origin", "v" + V)
        r, created = self.publish()
        self.assertTrue(created, r.stderr)

    def test_wrong_signer(self):
        self.refuses("not signed with the release key", STUB_CERT="f" * 64)

    def test_wrong_version_name(self):
        self.refuses("versionName is not", STUB_NAME="9.8.6")

    def test_wrong_version_code(self):
        self.refuses("versionCode", STUB_CODE="320")

    def test_missing_tag(self):
        self.git("tag", "-d", "v" + V)
        self.refuses("does not exist")

    def test_tag_on_another_commit(self):
        open(os.path.join(self.repo, "x"), "w").write("x")
        self.git("add", "-A")
        self.git("commit", "-qm", "later")
        self.refuses("does not point at the current commit")

    def test_tag_with_other_version(self):
        self.git("tag", "-d", "v" + V)
        self.write_gradle("9.8.6", CODE)
        self.git("commit", "-qam", "other")
        self.git("tag", "v" + V)
        self.refuses("does not have versionName")

    def test_another_app(self):
        self.refuses("not app.unbraid", STUB_ID="com.example")

    # GitHub's unsigned file goes along, only while it still proves the signed one.

    def unsigned(self, data=b"real apk"):
        open(self.apk + ".unsigned", "wb").write(data)

    def test_unsigned_file_is_published_too(self):
        self.unsigned()
        r, _ = self.publish()
        self.assertEqual(r.returncode, 0, r.stderr)
        log = open(self.ghlog).read()
        self.assertIn("unbraid-%s.apk.unsigned --repo" % V, log.split("release create")[1])
        self.assertIn("--source-digest " + self.git("rev-parse", "HEAD"), log)
        self.assertIn("--source-ref refs/heads/build/" + V, log)

    def test_unsigned_file_of_another_build(self):
        self.unsigned(b"other apk")
        self.refuses("not GitHub's file plus a signature")

    def test_unsigned_file_without_proof(self):
        self.unsigned()
        self.refuses("does not vouch", STUB_ATTEST="1")

    # release.sh github

    def key(self, text="storeFile=k.jks\nstorePassword=first secret\nkeyAlias=me\nkeyPassword=second=secret\n"):
        os.makedirs(os.path.join(self.repo, ".secrets"))
        open(os.path.join(self.repo, ".secrets/signing.properties"), "w").write(text)
        shutil.rmtree(self.d)

    def no_apk(self, text, **env):
        self.refuses(text, step="github", **env)
        self.assertFalse(os.path.exists(self.d), "nothing may be staged")

    def test_github_build_is_signed_here(self):
        self.key()
        r, _ = self.publish("github")
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(open(self.apk, "rb").read(), b"real apk+signature")
        self.assertEqual(open(self.apk + ".unsigned", "rb").read(), b"real apk")
        args, given = open(self.signlog).read().split("input:\n")
        self.assertEqual(given, "first secret\nsecond=secret\n")
        self.assertNotIn("secret", args + r.stdout + r.stderr)
        open(os.path.join(self.d, "notes.md"), "w").write("notes\n")
        r, created = self.publish()
        self.assertTrue(created, r.stderr)

    def test_failed_copy_does_not_leave_an_older_file_as_done(self):
        self.key()
        os.makedirs(self.d)
        self.stage(b"older apk")
        os.chmod(self.apk, 0o444)
        r, _ = self.publish("github")
        self.assertNotEqual(r.returncode, 0)
        self.assertNotIn("ready", r.stdout)

    def test_github_build_missing(self):
        self.key()
        self.no_apk("no finished GitHub build", STUB_RUN="")

    def test_github_build_without_proof_is_not_signed(self):
        self.key()
        self.no_apk("does not vouch", STUB_ATTEST="1")
        self.assertFalse(os.path.exists(self.signlog))

    def test_github_build_of_another_version_is_not_signed(self):
        self.key()
        self.no_apk("versionCode", STUB_CODE="320")
        self.assertFalse(os.path.exists(self.signlog))

    def test_signed_with_another_key(self):
        self.key()
        self.no_apk("not signed with the release key", STUB_CERT="f" * 64)

    def test_signing_changed_the_app(self):
        self.key()
        self.no_apk("not GitHub's file plus a signature", STUB_SIGNATURE="+more")

    def test_backslash_in_the_key_file(self):
        self.key("storePassword=a\\\\b\n")
        self.no_apk("backslash")

    def test_uncommitted_change_is_not_released(self):
        self.key()
        open(os.path.join(self.repo, "x"), "w").write("x")
        self.no_apk("uncommitted")

    # release.sh build, pushing to a folder that stands in for GitHub

    def branches(self):
        return subprocess.run(["git", "-C", self.origin, "branch", "--format=%(refname:short) %(objectname)"], capture_output=True, text=True).stdout

    def commit(self, name, text):
        os.makedirs(os.path.dirname(os.path.join(self.repo, name)), exist_ok=True)
        open(os.path.join(self.repo, name), "w").write(text)
        self.git("add", "-A")
        self.git("commit", "-qm", "more")

    def test_build_pushes_only_the_build_branch(self):
        before = self.git("rev-parse", "HEAD")
        self.commit("app/x", "x")
        r, _ = self.publish("build")
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(self.branches(), "build/%s %s\nmain %s\n" % (V, self.git("rev-parse", "HEAD"), before))

    def test_build_refuses_what_the_scan_finds(self):
        self.commit("app/x", "9" * 3 + "1" * 13)
        self.refuses("blocking line", step="build")
        self.assertNotIn("build/", self.branches())

    def test_build_needs_the_push_guard(self):
        self.git("config", "--unset", "core.hooksPath")
        self.refuses("guard is off", step="build")
        self.assertNotIn("build/", self.branches())


if __name__ == "__main__":
    unittest.main()
