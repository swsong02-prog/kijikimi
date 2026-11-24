"""실제 gitleaks로 임시 Git 저장소를 검사한다. gitleaks가 없으면 건너뛴다.

A1 탐지 없음 / A2 탐지 / A3 여러 커밋 중 하나 / A4 기본 브랜치 이력만 / A8 경로에 키 / A12 줄 번호 / A13 우회 시도 / S1 키 0건
"""
import hashlib
import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

from kijikimi import render, scan  # noqa: E402
from tests.helpers import commit_file, filler, fresh_budget, git, init_repo, synthetic_aws_key  # noqa: E402

GITLEAKS = os.environ.get("KIJIKIMI_GITLEAKS") or shutil.which("gitleaks") or os.path.expanduser("~/bin/gitleaks")


@unittest.skipUnless(os.path.exists(GITLEAKS) or shutil.which(GITLEAKS), "gitleaks 없음")
class IntegrationTest(unittest.TestCase):
    def setUp(self):
        self.repo = tempfile.mkdtemp()
        self.tmp = tempfile.mkdtemp()
        self.base = init_repo(self.repo)

    def scan(self, head):
        return scan.run_scan(self.repo, self.base, head, self.tmp, fresh_budget(), gitleaks=GITLEAKS)

    def assert_no_secret(self, secret, *texts):
        for t in texts:
            self.assertNotIn(secret, t)

    def test_a1_clean(self):
        head = commit_file(self.repo, "app.py", "print('hi')\n")
        self.assertEqual(self.scan(head)["status"], "clean")

    def test_a2_a12_found_with_line(self):
        key = synthetic_aws_key()
        head = commit_file(self.repo, "src/config.js", filler(11) + f'const k = "{key}";\n')
        r = self.scan(head)
        self.assertEqual(r["status"], "found", r)
        f = r["findings"][0]
        self.assertEqual(f["rule_label"], "AWS 접근 키")
        self.assertEqual(f["line"], 12)
        self.assertEqual(f["commit"], head)
        self.assertEqual(f["path_hash"], hashlib.sha256(b"src/config.js").hexdigest())
        body = render.render_found("o/r", r["findings"], "설명", "template", "m")
        self.assert_no_secret(key, body, json.dumps(r))
        self.assertEqual(os.listdir(self.tmp), [])

        # A12: 다음 커밋에서 앞에 5줄 추가해도 탐지 커밋·줄은 첫 커밋 기준
        head2 = commit_file(self.repo, "src/config.js", filler(5) + filler(11) + f'const k = "{key}";\n')
        r2 = self.scan(head2)
        self.assertIn((head, 12), [(x["commit"], x["line"]) for x in r2["findings"]])

    def test_a3_only_one_commit(self):
        commit_file(self.repo, "a.txt", "a\n")
        key = synthetic_aws_key()
        mid = commit_file(self.repo, "b.txt", f"key={key}\n")
        head = commit_file(self.repo, "c.txt", "c\n")
        r = self.scan(head)
        self.assertEqual({f["commit"] for f in r["findings"]}, {mid})

    def test_a4_history_only(self):
        key = synthetic_aws_key()
        commit_file(self.repo, "old.txt", f"key={key}\n")
        self.base = git(self.repo, "rev-parse", "HEAD")          # 키는 기본 브랜치 이력에만
        head = commit_file(self.repo, "new.txt", "clean\n")
        self.assertEqual(self.scan(head)["status"], "clean")

    def test_a14_fallback_secret_rule(self):
        """키지킴이 추가 규칙: 환경변수 기본값 비밀값 (실제 학생 프로젝트 사례 유형). 기본 규칙으로는 안 잡힌다."""
        val = __import__("secrets").token_hex(8)
        head = commit_file(self.repo, "app/config.py",
                           f'SECRET_KEY = os.getenv("SECRET_KEY", "dev-{val}")\n'
                           f'PORT = os.getenv("PORT", "8080")\n'
                           f'MODEL = os.getenv("MODEL_NAME", "qwen2.5:3b")\n')
        r = self.scan(head)
        self.assertEqual(r["status"], "found", r)
        self.assertEqual([(f["rule_label"], f["line"]) for f in r["findings"]], [("코드에 적힌 기본 비밀값", 1)])
        body = render.render_found("o/r", r["findings"], "설명", "template", "m")
        self.assertNotIn(val, body + json.dumps(r))

    def test_a14_fallback_rule_low_entropy_key_names(self):
        """엔트로피가 낮아 기본 규칙에 안 걸리는 값 + 다양한 키 이름 (Codex 8차 R1)."""
        lines = ['A = os.getenv("APIKEY", "development-default")',
                 'B = os.getenv("API_KEY", "development-default")',
                 'C = os.environ.get("SECRET_KEY") or "development-default"',
                 'D = process.env.apiKey || "development-default"',
                 'E = os.getenv("KEY", "development-default")',
                 'F = os.getenv("ACCESSKEY", "development-default")']
        head = commit_file(self.repo, "app/settings.py", "\n".join(lines) + "\n")
        r = self.scan(head)
        self.assertEqual(sorted(f["line"] for f in r["findings"]), [1, 2, 3, 4, 5, 6], r)
        self.assertEqual({f["rule_label"] for f in r["findings"]}, {"코드에 적힌 기본 비밀값"})

    def test_a14_fallback_rule_negatives(self):
        """필수 환경변수, 빈 기본값, 'key'로 끝나기만 하는 이름은 잡지 않는다 (Codex 7차 R2)."""
        head = commit_file(self.repo, "app/main.py",
                           'S = os.environ["SECRET_KEY"]\n'
                           'K = os.getenv("API_KEY", "")\n'
                           'M = os.getenv("MONKEY", "banana-split")\n'
                           'T = os.getenv("TURKEY", "stuffing")\n'
                           'C = os.getenv("CACHE_KEYSPACE", "default-space")\n')
        self.assertEqual(self.scan(head)["status"], "clean")

    def test_a14_fallback_rule_scans_test_dirs_too(self):
        """tests/ 폴더라고 빼지 않는다: 거기에도 실제 설정이 있을 수 있다 (Codex 7차 R1)."""
        head = commit_file(self.repo, "tests/config.py", 'S = os.getenv("SECRET_KEY", "shared-production-secret")\n')
        r = self.scan(head)
        self.assertEqual([f["rule_label"] for f in r["findings"]], ["코드에 적힌 기본 비밀값"])

    def test_a8_path_contains_secret(self):
        key = synthetic_aws_key()
        head = commit_file(self.repo, f"keys/{key}.txt", f"aws={key}\n")
        r = self.scan(head)
        self.assertEqual(r["status"], "found")
        body = render.render_found("o/r", r["findings"], "설명", "template", "m")
        self.assert_no_secret(key, body, json.dumps(r))
        self.assertNotIn("keys/", body)

    def test_a13_bypass_attempts(self):
        key = synthetic_aws_key()
        commit_file(self.repo, ".gitleaks.toml",
                    'title = "off"\n[allowlist]\npaths = [".*"]\nregexes = [".*"]\n')
        c1 = commit_file(self.repo, "x.py", f'k = "{key}"  # gitleaks:allow\n')
        # 실제로 유효한 지문(커밋 지정형 + 전역형)을 .gitleaksignore에 넣어 숨기기 시도
        head = commit_file(self.repo, ".gitleaksignore",
                           f"{c1}:x.py:aws-access-token:1\nx.py:aws-access-token:1\n")
        r = self.scan(head)
        self.assertEqual(r["status"], "found", r)
        self.assertEqual(len(r["findings"]), 1)

    def _conflict_setup(self):
        commit_file(self.repo, "f.txt", "a\n")
        git(self.repo, "checkout", "-q", "-b", "pr")
        commit_file(self.repo, "f.txt", "pr\n")
        git(self.repo, "checkout", "-q", "main")
        self.base = commit_file(self.repo, "f.txt", "main\n")
        git(self.repo, "checkout", "-q", "pr")

    def test_merge_conflict_resolution_secret_found(self):
        self._conflict_setup()
        subprocess.run(["git", "-C", self.repo, "merge", "-q", "main"], stdout=subprocess.DEVNULL,
                       stderr=subprocess.DEVNULL)
        key = synthetic_aws_key()
        head = commit_file(self.repo, "f.txt", f"k={key}\n", "merge")
        r = self.scan(head)
        self.assertEqual(r["status"], "found", r)
        self.assertEqual(r["findings"][0]["commit"], head)

    def test_merging_base_with_old_secret_stays_clean(self):
        git(self.repo, "checkout", "-q", "-b", "pr")
        commit_file(self.repo, "p.txt", "pr\n")
        git(self.repo, "checkout", "-q", "main")
        key = synthetic_aws_key()
        self.base = commit_file(self.repo, "m.txt", f"k={key}\n")
        git(self.repo, "checkout", "-q", "pr")
        git(self.repo, "merge", "-q", "--no-edit", "main")
        head = git(self.repo, "rev-parse", "HEAD")
        self.assertEqual(self.scan(head)["status"], "clean")

    def test_s1_run_py_dry_run_output(self):
        key = synthetic_aws_key()
        head = commit_file(self.repo, "cfg.env", f"AWS_KEY={key}\n")
        env = dict(os.environ, KIJIKIMI_DRY_RUN="1", KIJIKIMI_TARGET=self.repo, BASE_SHA=self.base,
                   HEAD_SHA=head, RUNNER_TEMP=self.tmp, GITHUB_REPOSITORY="o/r",
                   KIJIKIMI_GITLEAKS=GITLEAKS, OLLAMA_URL=os.environ.get("OLLAMA_URL", "http://127.0.0.1:9"))
        out = subprocess.run([sys.executable, os.path.join(ROOT, "run.py")], env=env,
                             stdout=subprocess.PIPE, stderr=subprocess.STDOUT, timeout=90).stdout.decode()
        self.assertIn("위험 1건", out)
        self.assert_no_secret(key, out)
        self.assertNotIn("cfg.env", out)


if __name__ == "__main__":
    unittest.main()
