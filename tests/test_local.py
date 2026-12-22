"""로컬(작성 단계) 검사 테스트. 실제 gitleaks + 실제 Git 저장소로 돈다. gitleaks가 없으면 건너뛴다.

AI는 가짜 caller로 대신하고, 실패 테스트마다 caller가 실제로 호출됐는지 확인한다.
"""
import os
import random
import shutil
import string
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from kijikimi import local  # noqa: E402
from tests.helpers import commit_file, git, init_repo  # noqa: E402
from tests.test_ai_detect import answer_all  # noqa: E402

GITLEAKS = os.environ.get("KIJIKIMI_GITLEAKS") or shutil.which("gitleaks") or os.path.expanduser("~/bin/gitleaks")
HAVE_GITLEAKS = bool(os.path.exists(GITLEAKS) or shutil.which(GITLEAKS))


def rand_lower(n=14):
    rnd = random.SystemRandom()
    return "".join(rnd.choice(string.ascii_lowercase + string.digits) for _ in range(n))


class Caller:
    """호출 여부를 기록하는 가짜 LLM."""

    def __init__(self, inner=None, exc=None, text=None):
        self.inner, self.exc, self.text, self.calls = inner, exc, text, 0

    def __call__(self, url, model, prompt, timeout):
        self.calls += 1
        if self.exc:
            raise self.exc
        if self.text is not None:
            return self.text
        return self.inner(url, model, prompt, timeout)


@unittest.skipUnless(HAVE_GITLEAKS, "gitleaks 없음")
class LocalTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.repo = os.path.join(self.tmp, "repo")
        init_repo(self.repo)
        git(self.repo, "config", "core.autocrlf", "false")
        self.secret = "dev-" + rand_lower()
        self.keyline = f'SECRET_KEY = os.getenv("SECRET_KEY", "{self.secret}")\n'
        # AI 후보: 규칙(gitleaks)이 놓치는 하드코딩 비밀번호
        self.pw = rand_lower(10) + "!"
        self.ai_line = f'DB_PASSWORD = "{self.pw}"\n'
        commit_file(self.repo, "app.py", "x = 1\n")
        self.mark_pushed()

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def mark_pushed(self):
        git(self.repo, "update-ref", "refs/remotes/origin/main", "HEAD")

    def write(self, path, content, mode="a"):
        with open(os.path.join(self.repo, path), mode, encoding="utf-8", newline="\n") as fh:
            fh.write(content)

    def stage(self, *paths):
        git(self.repo, "add", *paths)

    def run_local(self, **kw):
        buf = []
        kw.setdefault("gitleaks", GITLEAKS)
        code = local.run(self.repo, out=buf.append, **kw)
        text = "\n".join(buf)
        self.assertNotIn(self.secret, text)
        self.assertNotIn(self.pw, text)
        return code, text

    # ---- staged 범위
    def test_staged_key_found(self):
        self.write("app.py", self.keyline)
        self.stage("app.py")
        code, text = self.run_local()
        self.assertEqual(code, 2)
        self.assertIn("코드에 적힌 기본 비밀값", text)
        self.assertIn("발견되지 않았어요", text)
        self.assertIn("폐기·재발급", text)
        self.assertNotIn("app.py", text)   # 기본 출력엔 경로 원문 없음

    def test_unstaged_only_clean(self):
        self.write("app.py", self.keyline)
        code, _ = self.run_local()
        self.assertEqual(code, 0)

    def test_partially_staged_key_line_unstaged(self):
        self.write("app.py", "y = 2\n")
        self.stage("app.py")
        self.write("app.py", self.keyline)
        code, _ = self.run_local()
        self.assertEqual(code, 0)

    def test_staged_removal_only_clean(self):
        self.write("app.py", self.keyline)
        self.stage("app.py")
        git(self.repo, "commit", "-q", "-m", "key")
        self.mark_pushed()
        self.write("app.py", 'x = 1\nSECRET_KEY = os.environ["SECRET_KEY"]\n', mode="w")
        self.stage("app.py")
        code, _ = self.run_local()
        self.assertEqual(code, 0)

    # ---- 우회 방지
    def test_gitleaksignore_bypass_blocked(self):
        self.write("app.py", self.keyline)
        self.write(".gitleaksignore", "app.py:kijikimi-fallback-secret:2\n", mode="w")
        self.stage("app.py", ".gitleaksignore")
        code, _ = self.run_local()
        self.assertEqual(code, 2)

    def test_gitleaks_allow_bypass_blocked(self):
        self.write("app.py", self.keyline.rstrip("\n") + "  # gitleaks:allow\n")
        self.stage("app.py")
        code, _ = self.run_local()
        self.assertEqual(code, 2)

    # ---- 출력 비노출
    def test_secret_in_filename_not_printed(self):
        name = f"cfg_{self.secret}.py"
        self.write(name, self.keyline, mode="w")
        self.stage(name)
        code, text = self.run_local()   # run_local이 원문 미포함을 단언
        self.assertEqual(code, 2)
        self.assertIn("파일#", text)

    def test_show_paths_for_humans(self):
        self.write("app.py", self.keyline)
        self.stage("app.py")
        buf = []
        code = local.run(self.repo, out=buf.append, gitleaks=GITLEAKS, show_paths=True)
        self.assertEqual(code, 2)
        self.assertIn("app.py", "\n".join(buf))

    # ---- push 안 한 커밋 범위
    def test_unpushed_commit_key_then_removed(self):
        self.write("app.py", self.keyline)
        self.stage("app.py")
        git(self.repo, "commit", "-q", "-m", "add key")
        self.write("app.py", "x = 1\n", mode="w")
        self.stage("app.py")
        git(self.repo, "commit", "-q", "-m", "remove key")
        code, text = self.run_local()
        self.assertEqual(code, 2)
        self.assertIn("커밋 ", text)
        self.assertIn("폐기하고 새로 발급", text)

    def test_no_base_history_unchecked(self):
        git(self.repo, "update-ref", "-d", "refs/remotes/origin/main")
        code, text = self.run_local()
        self.assertEqual(code, 5)
        self.assertIn("이력 미검사", text)

    def test_no_base_but_staged_key_found(self):
        git(self.repo, "update-ref", "-d", "refs/remotes/origin/main")
        self.write("app.py", self.keyline)
        self.stage("app.py")
        code, _ = self.run_local()
        self.assertEqual(code, 2)

    def test_linked_worktree_rejected(self):
        wt = os.path.join(self.tmp, "wt")
        git(self.repo, "worktree", "add", "-q", wt, "-b", "other")
        buf = []
        code = local.run(wt, out=buf.append, gitleaks=GITLEAKS)
        self.assertEqual(code, 1)
        self.assertIn("worktree", "\n".join(buf))

    def test_gitleaks_missing_is_incomplete(self):
        code, text = self.run_local(gitleaks=os.path.join(self.tmp, "no-such-gitleaks"))
        self.assertEqual(code, 1)
        self.assertIn("미완료", text)

    # ---- AI
    def stage_ai_candidate(self):
        self.write("db.py", self.ai_line, mode="w")
        self.stage("db.py")

    def test_ai_review_needed(self):
        self.stage_ai_candidate()
        c = Caller(answer_all("secret"))
        code, text = self.run_local(use_ai=True, ai_caller=c)
        self.assertEqual(c.calls, 1)
        self.assertEqual(code, 3)
        self.assertIn("AI 검토 필요", text)

    def test_ai_unavailable(self):
        self.stage_ai_candidate()
        c = Caller(exc=ConnectionRefusedError())
        code, _ = self.run_local(use_ai=True, ai_caller=c)
        self.assertEqual(c.calls, 1)
        self.assertEqual(code, 4)

    def test_ai_malformed(self):
        self.stage_ai_candidate()
        c = Caller(text="{not json")
        code, _ = self.run_local(use_ai=True, ai_caller=c)
        self.assertEqual(c.calls, 1)
        self.assertEqual(code, 4)

    def test_rule_beats_ai_failure(self):
        self.stage_ai_candidate()
        self.write("app.py", self.keyline)
        self.stage("app.py")
        c = Caller(exc=ConnectionRefusedError())
        code, _ = self.run_local(use_ai=True, ai_caller=c)
        self.assertEqual(c.calls, 1)
        self.assertEqual(code, 2)

    def test_no_base_beats_ai_review(self):
        git(self.repo, "update-ref", "-d", "refs/remotes/origin/main")
        self.stage_ai_candidate()
        c = Caller(answer_all("secret"))
        code, _ = self.run_local(use_ai=True, ai_caller=c)
        self.assertEqual(c.calls, 1)
        self.assertEqual(code, 5)

    def test_ai_failure_beats_no_base(self):
        git(self.repo, "update-ref", "-d", "refs/remotes/origin/main")
        self.stage_ai_candidate()
        c = Caller(exc=ConnectionRefusedError())
        code, _ = self.run_local(use_ai=True, ai_caller=c)
        self.assertEqual(c.calls, 1)
        self.assertEqual(code, 4)

    def test_ai_truncated_is_incomplete(self):
        lines = "".join(f'DB_PASSWORD_{i} = "{rand_lower(10)}!"\n' for i in range(4))
        for f in range(4):   # 4개 파일 × 4줄 = 16 후보 > 상한 12
            self.write(f"m{f}.py", lines, mode="w")
            self.stage(f"m{f}.py")
        c = Caller(answer_all("not_secret", "other"))
        code, text = self.run_local(use_ai=True, ai_caller=c)
        self.assertEqual(c.calls, 1)
        self.assertEqual(code, 4)
        self.assertIn("일부만", text)


    # ---- Codex 검수 반영
    def test_head_lookup_failure_is_incomplete(self):
        from unittest import mock
        real = local._git_rc

        def fake(repo, args, timeout=local.GIT_TIMEOUT_S):
            if args[:1] == ["rev-parse"]:
                return None, None   # git 실행 실패·시간 초과
            return real(repo, args, timeout)
        with mock.patch.object(local, "_git_rc", fake):
            code, text = self.run_local()
        self.assertEqual(code, 1)
        self.assertIn("검사 미완료", text)

    def test_unborn_branch_history_complete(self):
        repo2 = os.path.join(self.tmp, "fresh")
        os.makedirs(repo2)
        git(repo2, "init", "-q", "-b", "main")
        buf = []
        code = local.run(repo2, out=buf.append, gitleaks=GITLEAKS)
        self.assertEqual(code, 0)
        self.assertIn("아직 커밋이 없어", " ".join(buf))

    def test_ai_empty_staged_diff_is_complete(self):
        c = Caller(answer_all("secret"))
        code, _ = self.run_local(use_ai=True, ai_caller=c)
        self.assertEqual(c.calls, 0)
        self.assertEqual(code, 0)

    def test_ai_staged_deletion_only_is_complete(self):
        self.write("app.py", "", mode="w")
        self.stage("app.py")
        c = Caller(answer_all("secret"))
        code, _ = self.run_local(use_ai=True, ai_caller=c)
        self.assertEqual(code, 0)

    def test_staged_key_without_history_gets_revoke_advice(self):
        git(self.repo, "update-ref", "-d", "refs/remotes/origin/main")
        self.write("app.py", self.keyline)
        self.stage("app.py")
        code, text = self.run_local()
        self.assertEqual(code, 2)
        self.assertIn("폐기하고 새로 발급", text)
        self.assertNotIn("발견되지 않았어요", text)


    # ---- Codex 2차 검수 반영
    def test_alternate_index_env_rejected(self):
        from unittest import mock
        with mock.patch.dict(os.environ, {"GIT_INDEX_FILE": os.path.join(self.tmp, "alt-index")}):
            code, text = self.run_local()
        self.assertEqual(code, 1)
        self.assertIn("GIT_INDEX_FILE", text)

    def test_show_paths_history_deleted_file(self):
        self.write("tmpcfg.py", self.keyline, mode="w")
        self.stage("tmpcfg.py")
        git(self.repo, "commit", "-q", "-m", "add")
        git(self.repo, "rm", "-q", "tmpcfg.py")
        git(self.repo, "commit", "-q", "-m", "rm")
        buf = []
        code = local.run(self.repo, out=buf.append, gitleaks=GITLEAKS, show_paths=True)
        self.assertEqual(code, 2)
        self.assertIn("tmpcfg.py", " ".join(buf))


class DecideTest(unittest.TestCase):
    def test_precedence(self):
        d = local.decide
        self.assertEqual(d(set()), 0)
        self.assertEqual(d({3, 5}), 5)
        self.assertEqual(d({3, 4, 5}), 4)
        self.assertEqual(d({1, 4}), 1)
        self.assertEqual(d({1, 2, 3, 4, 5}), 2)


if __name__ == "__main__":
    unittest.main()
