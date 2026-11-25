"""AI 탐지 테스트. 실제 LLM 없이 가짜 caller로 돈다 (git은 실제로 사용)."""
import json
import os
import random
import string
import sys
import tempfile
import time
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

from kijikimi import ai_detect, render  # noqa: E402
from kijikimi.budget import Budget  # noqa: E402
from tests.helpers import commit_file, fresh_budget, init_repo  # noqa: E402


def rand_value(n=12):
    rnd = random.SystemRandom()
    return "".join(rnd.choice(string.ascii_letters + string.digits) for _ in range(n)) + "!"


def answer_all(verdict="secret", kind="hardcoded_credential"):
    """프롬프트의 블록 수만큼 같은 답을 돌려주는 가짜 LLM."""
    def caller(url, model, prompt, timeout):
        n = prompt.count("\n[") + (1 if prompt.startswith("[") else 0)
        return json.dumps({"items": [{"id": i, "verdict": verdict, "kind": kind} for i in range(1, n + 1)]})
    return caller


class MaskTest(unittest.TestCase):
    def test_values_never_survive(self):
        v = rand_value()
        lines = [
            ("a.py", f'DB_PASSWORD = "{v}"'),
            ("a.py", f"SECRET = '{v}'  # {v}"),
            ("a.js", f"const k = process.env.JWT_SECRET || `{v}`;"),
            ("a.js", f'const c = {{"password": "{v}"}}'),
            ("a.py", f'URL = "postgres://u:{v}@h/db"'),
            ("a.py", f'X = """{v}'),
            ("a.py", f"Y = '{v}"),          # 닫히지 않은 따옴표
            ("a.py", f"token = {v}"),       # 따옴표 없는 값 (숫자·기호 섞임)
            (".env", f"POSTGRES_PASSWORD={v}"),
            (".env", f'export API_TOKEN="{v}" # c'),
            ("c.yml", f"  password: {v}"),
            ("c.properties", f"db.password={v}"),
            ("a.py", f'f(x, "{v}")'),
        ]
        for path, line in lines:
            m = ai_detect.mask_line(path, line)
            self.assertNotIn(v, m, (path, line, m))
            self.assertNotIn(v[:8], m, (path, line, m))

    def test_value_position_name_like_string_is_masked(self):
        # 값 자리의 '이름처럼 생긴' 문자열도 가린다 (비밀번호가 단어일 수 있음)
        m = ai_detect.mask_line("a.py", 'password = "supersecretpassword"')
        self.assertNotIn("supersecret", m)
        m = ai_detect.mask_line("a.py", 'os.getenv("SECRET_KEY", "secretkey")')
        self.assertIn('"SECRET_KEY"', m)
        self.assertNotIn("secretkey", m.replace("SECRET_KEY", ""))

    def test_r1_codex_review_leaks(self):
        # 아무 함수 인자는 이름 자리가 아니다 / 숫자도 가린다
        m = ai_detect.mask_line("a.py", 'password = foo("supersecretpassword") + "abcdef"')
        self.assertNotIn("supersecret", m)
        m = ai_detect.mask_line("a.py", 'password = 1234 + "abcdef"')
        self.assertNotIn("1234", m)
        self.assertIn("<NUM len=4>", m)
        # 2차 검수: 단어 경계 없는 조회 함수, 아무 대괄호, 숫자 섞인 맨 단어
        for line, leak in [('password = myenv("supersecretpassword") + "fallbackvalue"', "supersecret"),
                           ('password = values["supersecretpassword"] + "fallbackvalue"', "supersecret"),
                           ('password = abc12 + "fallbackvalue"', "abc12")]:
            self.assertNotIn(leak, ai_detect.mask_line("a.py", line), line)
        self.assertIn('"SECRET_KEY"', ai_detect.mask_line("a.py", 'x = os.environ["SECRET_KEY"]'))
        self.assertTrue(ai_detect._has_value("a.py", "password = 1234"))
        # 3차 검수: 점 뒤에 붙은 조회 이름, 숫자 섞인 변수 이름은 값이 아님
        for line in ['password = client.env("supersecretpassword") + "fallbackvalue"',
                     'password = values.config["supersecretpassword"] + "fallbackvalue"']:
            self.assertNotIn("supersecret", ai_detect.mask_line("a.py", line), line)
        for ok in ['os.getenv("SECRET_KEY", "x1234567")', 'os.environ.get("API_TOKEN")',
                   'process.env["JWT_SECRET"]', 'ENV.fetch("SECRET_KEY_BASE", "x1234567")']:
            self.assertRegex(ai_detect.mask_line("a.rb", ok), r'"[A-Z_]+"', ok)
        self.assertFalse(ai_detect._has_value("a.py", 'PASSWORD_1234 = os.getenv("SECRET_KEY")'))

    def test_key_names_visible(self):
        self.assertIn('"SECRET_KEY"', ai_detect.mask_line("a.py", 'os.getenv("SECRET_KEY", "x1234567")'))
        self.assertIn('"password"', ai_detect.mask_line("a.js", '{"password": "x1234567"}'))
        self.assertEqual(ai_detect.mask_line(".env", "API_KEY=${API_KEY}"), "API_KEY=<ENV_REF>")


class SecretNameTest(unittest.TestCase):
    def test_names(self):
        for yes in ["WORKER_KEY = 1", "apiKey:", "db_password", "JWT_SECRET", "client_secret", "key = 1"]:
            self.assertTrue(ai_detect.SECRET_NAME.search(yes), yes)
        for no in ["monkeys = 1", "MONKEY", "keyboard", "hotkeys"]:
            self.assertFalse(ai_detect.SECRET_NAME.search(no), no)


class CandidateTest(unittest.TestCase):
    def setUp(self):
        self.repo = tempfile.mkdtemp()
        self.base = init_repo(self.repo)

    def cands(self, head, skip=frozenset()):
        diff = ai_detect.git_diff(self.repo, self.base, head, 5)
        return ai_detect.pick_candidates(ai_detect.parse_diff(diff), skip)

    def test_picks_value_lines_only(self):
        head = commit_file(self.repo, "app/c.py",
                           'import os\nAPI_KEY = os.environ["API_KEY"]\nPASSWORD_MIN = "8"\n'
                           f'DB_PASSWORD = "{rand_value()}"\nname = "kim"\n')
        cands, _ = self.cands(head)
        self.assertEqual([c["line"] for c in cands], [4])

    def test_skip_gitleaks_lines(self):
        head = commit_file(self.repo, "c.py", f'DB_PASSWORD = "{rand_value()}"\n')
        ph = ai_detect.hashlib.sha256(b"c.py").hexdigest()
        self.assertEqual(self.cands(head, frozenset({(ph, 1)}))[0], [])

    def test_per_file_and_total_caps(self):
        body = "".join(f'PASSWORD_{i} = "{rand_value()}"\n' for i in range(20))
        head = commit_file(self.repo, "many.py", body)
        cands, truncated = self.cands(head)
        self.assertEqual(len(cands), ai_detect.MAX_PER_FILE)
        self.assertTrue(truncated)

    def test_unicode_and_space_paths(self):
        head = commit_file(self.repo, "설정 폴더/my conf.py", f'DB_PASSWORD = "{rand_value()}"\n')
        cands, _ = self.cands(head)
        self.assertEqual(cands[0]["path_hash"], ai_detect.hashlib.sha256("설정 폴더/my conf.py".encode()).hexdigest())

    def test_r1_plusplus_line_inside_hunk(self):
        # 내용이 '++ x'인 줄은 diff에서 '+++ x'가 된다. 파일 머리말로 착각하면 뒤 줄을 놓친다.
        head = commit_file(self.repo, "notes.py", f'++ password\npassword = "{rand_value()}"\n')
        cands, _ = self.cands(head)
        self.assertEqual([(c["line"]) for c in cands], [2])

    def test_r1_line_numbers_across_hunks_and_no_newline(self):
        body = "".join(f"x{i} = {i}\n" for i in range(1, 31))
        commit_file(self.repo, "m.py", body)
        self.base = ai_detect.subprocess.run(["git", "-C", self.repo, "rev-parse", "HEAD"],
                                             stdout=ai_detect.subprocess.PIPE).stdout.decode().strip()
        lines = body.splitlines()
        lines[1] = f'DB_PASSWORD = "{rand_value()}"'
        del lines[10]
        lines[25] = f'API_TOKEN = "{rand_value()}"'
        head = commit_file(self.repo, "m.py", "\n".join(lines))      # 마지막 줄 개행 없음
        cands, _ = self.cands(head)
        self.assertEqual([c["line"] for c in cands], [2, 26])

    def test_prompt_has_no_value_or_path(self):
        v = rand_value()
        head = commit_file(self.repo, "secret_dir/db.py", f'DB_PASSWORD = "{v}"\n')
        cands, _ = self.cands(head)
        p = ai_detect.build_prompt(cands)
        self.assertNotIn(v, p)
        self.assertNotIn("secret_dir", p)


class VerdictTest(unittest.TestCase):
    def test_strict(self):
        ok = json.dumps({"items": [{"id": 1, "verdict": "secret", "kind": "other"},
                                   {"id": 2, "verdict": "not_secret", "kind": "config_name"}]})
        self.assertEqual(ai_detect.parse_verdicts(ok, 2), {1: ("secret", "other"), 2: ("not_secret", "config_name")})
        bad = [
            "not json",
            json.dumps({"items": [{"id": 1, "verdict": "secret", "kind": "other"}]}),                    # 하나 빠짐
            json.dumps({"items": [{"id": 1, "verdict": "secret", "kind": "other"}] * 2}),                # 중복
            json.dumps({"items": [{"id": 1, "verdict": "yes", "kind": "other"},
                                  {"id": 2, "verdict": "secret", "kind": "other"}]}),                    # 모르는 값
            json.dumps({"items": [{"id": 3, "verdict": "secret", "kind": "other"},
                                  {"id": 2, "verdict": "secret", "kind": "other"}]}),                    # 모르는 id
            json.dumps({"items": [{"id": True, "verdict": "secret", "kind": "other"},
                                  {"id": 2, "verdict": "secret", "kind": "other"}]}),
            json.dumps({"items": [{"id": 1, "verdict": [], "kind": "other"},                         # 타입 오류
                                  {"id": 2, "verdict": "secret", "kind": {}}]}),
            json.dumps([1, 2]),
        ]
        for b in bad:
            self.assertIsNone(ai_detect.parse_verdicts(b, 2), b)


class DetectTest(unittest.TestCase):
    def setUp(self):
        self.repo = tempfile.mkdtemp()
        self.base = init_repo(self.repo)
        self.v = rand_value()
        self.head = commit_file(self.repo, "db.py", f'DB_PASSWORD = "{self.v}"\nTOKEN_TYPE = "bearer"\n')

    def run_detect(self, caller, budget=None):
        return ai_detect.detect(self.repo, self.base, self.head, budget or fresh_budget(), "http://x", "m",
                                caller=caller)

    def test_found_and_safe_output(self):
        r = self.run_detect(answer_all())
        self.assertEqual(r["status"], "ok")
        self.assertEqual([f["line"] for f in r["findings"]], [1, 2])
        body = render.render_clean(repo="o/r", pr="3", ai=r)
        self.assertIn("검토 필요 2건", body)
        self.assertIn("https://github.com/o/r/pull/3/files#diff-", body)
        self.assertNotIn(self.v, body)
        self.assertNotIn("db.py", body)

    def test_not_secret_and_placeholder_dropped(self):
        self.assertEqual(self.run_detect(answer_all("not_secret"))["findings"], [])
        self.assertEqual(self.run_detect(answer_all("secret", "test_placeholder"))["findings"], [])
        self.assertEqual(self.run_detect(answer_all("unsure"))["findings"], [])

    def test_llm_failures_skip_with_notice(self):
        def boom(*a):
            raise OSError("down")
        for caller in (boom, lambda *a: "garbage", lambda *a: json.dumps({"items": []})):
            r = self.run_detect(caller)
            self.assertEqual((r["status"], r["reason"]), ("skipped", "llm"))
            body = render.render_clean(repo="o/r", pr="3", ai=r)
            self.assertIn("탐지 없음", body)
            self.assertIn("AI 검사는 이번에 생략됐어요", body)

    def test_slow_llm_cut_by_deadline(self):
        def slow(url, model, prompt, timeout):
            time.sleep(30)
        budget = Budget(time.time(), total=8 + ai_detect.AI_MIN_S + 1)   # AI에 약 7초만 남김
        t = time.time()
        r = self.run_detect(slow, budget)
        self.assertLess(time.time() - t, 10)
        self.assertEqual(r["reason"], "llm")

    def test_no_budget_or_off(self):
        r = self.run_detect(answer_all(), Budget(time.time(), total=9))
        self.assertEqual(r["reason"], "budget")
        r = ai_detect.detect(self.repo, self.base, self.head, fresh_budget(), "", "m", caller=answer_all())
        self.assertEqual(r["reason"], "off")
        self.assertEqual(render.ai_section("o/r", "3", r), [])

    def test_bad_sha_is_diff_error(self):
        r = ai_detect.detect(self.repo, "0" * 40, self.head, fresh_budget(), "http://x", "m", caller=answer_all())
        self.assertEqual((r["status"], r["reason"]), ("skipped", "diff"))


if __name__ == "__main__":
    unittest.main()
