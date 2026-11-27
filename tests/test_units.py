import hashlib
import json
import os
import sys
import tempfile
import unittest
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from kijikimi import comment, explain, render, rules, scan  # noqa: E402
from kijikimi.budget import Budget  # noqa: E402
from kijikimi.sanitize import ReportError, sanitize  # noqa: E402
from tests.helpers import fresh_budget, sha, synthetic_aws_key  # noqa: E402

FAKE = [sys.executable, os.path.join(os.path.dirname(os.path.abspath(__file__)), "fake_gitleaks.py")]


class FakeClock:
    def __init__(self, t=0.0):
        self.t = t

    def __call__(self):
        return self.t


class BudgetTest(unittest.TestCase):
    def test_reserve_and_caps(self):
        clk = FakeClock(0)
        b = Budget(0, total=45, clock=clk)
        self.assertEqual(b.for_step(15), 15)
        clk.t = 30
        self.assertEqual(b.for_step(15), 7)      # 45-30-8
        clk.t = 40
        self.assertEqual(b.for_step(15), 0)
        self.assertEqual(b.for_api(), 5)
        clk.t = 50
        self.assertTrue(b.over())
        self.assertEqual(b.for_api(), 1)          # 늦어도 댓글은 1회 시도


class SanitizeTest(unittest.TestCase):
    def test_keeps_only_safe_fields(self):
        key = synthetic_aws_key()
        raw = [{"RuleID": "aws-access-token", "File": "src/a.js", "StartLine": 3, "Commit": sha("b"),
                "Secret": key, "Match": key, "Fingerprint": "x:" + key, "Author": "a", "Email": "e"}]
        out = sanitize(raw)
        self.assertEqual(out, [{"rule_label": "AWS 접근 키",
                                "path_hash": hashlib.sha256(b"src/a.js").hexdigest(),
                                "line": 3, "commit": sha("b")}])
        self.assertNotIn(key, json.dumps(out))
        self.assertNotIn("src/a.js", json.dumps(out))

    def test_unknown_rule_and_bad_values(self):
        out = sanitize([{"RuleID": "weird", "File": "", "StartLine": True, "Commit": "abc1234"}])
        self.assertEqual(out[0]["rule_label"], rules.OTHER)
        self.assertIsNone(out[0]["path_hash"])
        self.assertIsNone(out[0]["line"])
        self.assertIsNone(out[0]["commit"])

    def test_bad_shape(self):
        with self.assertRaises(ReportError):
            sanitize({"a": 1})
        with self.assertRaises(ReportError):
            sanitize(["x"])

    def test_dedupe(self):
        item = {"RuleID": "aws-access-token", "File": "a", "StartLine": 1, "Commit": sha("c")}
        self.assertEqual(len(sanitize([item, dict(item)])), 1)


class ScanFakeTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.repo = tempfile.mkdtemp()
        os.mkdir(os.path.join(self.repo, ".git"))

    def run_mode(self, mode, budget=None, **extra):
        os.environ["FAKE_MODE"] = mode
        os.environ.update(extra)
        return scan.run_scan(self.repo, sha("1"), sha("2"), self.tmp, budget or fresh_budget(), gitleaks=FAKE)

    def leftovers(self):
        return os.listdir(self.tmp)

    def test_clean(self):
        self.assertEqual(self.run_mode("clean")["status"], "clean")

    def test_found_and_raw_deleted(self):
        key = synthetic_aws_key()
        r = self.run_mode("found", FAKE_SECRET=key)
        self.assertEqual(r["status"], "found")
        self.assertEqual(len(r["findings"]), 1)
        self.assertNotIn(key, json.dumps(r))
        self.assertEqual(self.leftovers(), [])

    def test_bad_json_is_error(self):
        r = self.run_mode("badjson")
        self.assertEqual((r["status"], r["reason"]), ("error", "report"))
        self.assertEqual(self.leftovers(), [])

    def test_exit2_without_findings_is_error(self):
        self.assertEqual(self.run_mode("empty2")["status"], "error")

    def test_other_exit_is_error(self):
        self.assertEqual(self.run_mode("crash")["reason"], "exec")

    def test_timeout(self):
        r = self.run_mode("hang", budget=Budget(0, total=10, clock=FakeClock(0)))  # for_step = 2초
        self.assertEqual((r["status"], r["reason"]), ("error", "timeout"))

    def test_requires_real_git_dir(self):
        os.rmdir(os.path.join(self.repo, ".git"))
        self.assertEqual(self.run_mode("clean")["reason"], "input")
        os.symlink(self.tmp, os.path.join(self.repo, ".git"))
        self.assertEqual(self.run_mode("clean")["reason"], "input")

    def test_only_stale_workdirs_cleaned(self):
        old = os.path.join(self.tmp, "kijikimi-old")
        live = os.path.join(self.tmp, "kijikimi-live")
        os.mkdir(old)
        os.mkdir(live)
        os.utime(old, (0, 0))                      # 아주 오래된 잔여물
        self.run_mode("clean")
        self.assertEqual(self.leftovers(), ["kijikimi-live"])   # 진행 중일 수 있는 폴더는 남김

    def test_r1_nothing_on_disk_while_running(self):
        """gitleaks가 결과를 낸 뒤 멈춘 상태(취소 직전)에도 임시폴더에 보고서가 없다."""
        import threading
        key = synthetic_aws_key()
        os.environ.update(FAKE_MODE="found_then_hang", FAKE_SECRET=key)
        b = Budget(0, total=13, clock=FakeClock(0))           # gitleaks 제한 5초
        t = threading.Thread(target=lambda: scan.run_scan(self.repo, sha("1"), sha("2"), self.tmp, b, gitleaks=FAKE))
        t.start()
        import time as _t
        _t.sleep(1.5)
        for root, _, files in os.walk(self.tmp):
            for f in files:
                with open(os.path.join(root, f), encoding="utf-8", errors="ignore") as fh:
                    self.assertNotIn(key, fh.read())
            self.assertEqual(files, [])
        t.join()

    def test_concurrent_runs_use_separate_reports(self):
        import threading
        key = synthetic_aws_key()
        results = []

        def one():
            results.append(scan.run_scan(self.repo, sha("1"), sha("2"), self.tmp, fresh_budget(), gitleaks=FAKE))
        os.environ.update(FAKE_MODE="found", FAKE_SECRET=key)
        ts = [threading.Thread(target=one) for _ in range(4)]
        [t.start() for t in ts]
        [t.join() for t in ts]
        self.assertEqual([r["status"] for r in results], ["found"] * 4)
        self.assertEqual(self.leftovers(), [])

    def test_bad_sha_input(self):
        r = scan.run_scan(self.repo, "main", sha("2"), self.tmp, fresh_budget(), gitleaks=FAKE)
        self.assertEqual((r["status"], r["reason"]), ("error", "input"))

    def test_command_pins_config(self):
        cmd = scan.build_command("gitleaks", self.repo, sha("1"), sha("2"))
        self.assertEqual(cmd[-1], os.path.join(os.path.abspath(self.repo), ".git"))   # 작업 트리가 아닌 .git
        self.assertEqual(cmd[cmd.index("--report-path") + 1], "-")   # 디스크에 보고서를 쓰지 않음
        self.assertIn("--config", cmd)
        self.assertIn("--ignore-gitleaks-allow", cmd)
        self.assertIn("--gitleaks-ignore-path", cmd)
        self.assertIn("--redact", cmd)


class ExplainTest(unittest.TestCase):
    F = [{"rule_label": "AWS 접근 키", "path_hash": None, "line": 1, "commit": None}]

    def test_validate_markup_and_dangling(self):
        """실제 모델 비교(11/21)에서 나온 출력: 굵게 표시·중간 목록·맥락 없는 시작은 템플릿으로."""
        for bad in [
            "토큰이 노출되면 **계정 권한으로 코드를 바꿀 수 있어요**.",
            "AWS 키가 노출되면 다음 피해가 생길 수 있어요: 1. 데이터가 유출될 수 있어요.",
            "그러면 사용자들이 잘못된 정보를 받거나 피싱을 당할 수 있어요.",
            "이 키는 가짜 키일 수 있어서 피해가 생길 수 있는 정도는 크지 않아요.",
            "가짜라서 유출돼도 위험은 낮을 수 있어요.",
            "웹훅 주소는 아마 바뀌었을 거예요. 이를 통해 정보가 유출될 수 있어요.",
        ]:
            self.assertIsNone(explain.validate(bad), bad)
        # '가짜 알림'처럼 피해를 말하는 문장은 남긴다
        self.assertIsNotNone(explain.validate("웹훅 주소가 새면 누구나 우리 채널에 가짜 알림을 보낼 수 있어요."))
        ok = "웹훅 주소가 새면 누구나 우리 채널에 피싱 링크를 보낼 수 있어요. 이로 인해 팀원이 속을 수 있어요."
        self.assertIsNotNone(explain.validate(ok))

    def test_prompt_grounded_in_fixed_facts(self):
        p = explain.build_prompt([("Slack 웹훅 주소", 1)])
        self.assertIn(rules.WHY["Slack 웹훅 주소"], p)
        self.assertNotIn("커밋 기록에 남는다는 점을 꼭", p)

    def test_validate(self):
        good ="AWS 키가 공개되면 다른 사람이 내 계정으로 서버를 만들 수 있어요. 파일에서 지워도 커밋 기록에 남아요."
        self.assertEqual(explain.validate(good), "AWS 키가 공개되면 다른 사람이 내 계정으로 서버를 만들 수 있어요.")
        for bad in ["", "a" * 10, "키" * 401, "자세한 내용은 https://example.com 에서 확인해요.",
                    "`git rm` 명령으로 지우면 해결돼요.", "파일만 삭제하면 됩니다 걱정 마세요.",
                    f"키는 {synthetic_aws_key()} 이에요 위험해요.", "- 위험해요 정말 위험해요",
                    "src/config.js 파일이 위험해요."]:
            self.assertIsNone(explain.validate(bad), bad)

    def test_prompt_has_no_location(self):
        p = explain.build_prompt(explain.label_counts(self.F + self.F))
        self.assertIn("AWS 접근 키: 2건", p)

    def test_fallbacks(self):
        def boom(*a):
            raise TimeoutError()
        text, src = explain.explain(self.F, fresh_budget(), "http://x", "m", caller=boom)
        self.assertEqual(src, "template")
        self.assertIn("커밋 기록", text)
        text, src = explain.explain(self.F, fresh_budget(), "http://x", "m", caller=lambda *a: "rm -rf 하세요")
        self.assertEqual(src, "template")
        text, src = explain.explain(self.F, Budget(0, total=12, clock=FakeClock(0)), "http://x", "m",
                                    caller=lambda *a: "AWS 키가 새면 남이 내 계정으로 서버를 만들 수 있어요.")
        self.assertEqual(src, "template")  # 예산 4초 < 5초

    def test_r3_absolute_deadline_on_slow_server(self):
        """1초마다 한 조각씩 보내는 느린 서버: 소켓 timeout에는 안 걸리지만 전체 마감에서 끊겨야 한다."""
        import http.server
        import time as _t

        class Slow(http.server.BaseHTTPRequestHandler):
            def do_GET(self):                 # /api/version: 살아 있는 척 → 생성 요청까지 간다
                self.send_response(200)
                self.end_headers()
                self.wfile.write(b'{"version":"test"}')

            def do_POST(self):
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.end_headers()
                try:
                    for _ in range(30):
                        self.wfile.write(b" ")
                        self.wfile.flush()
                        _t.sleep(1)
                except OSError:
                    pass

            def log_message(self, *a):
                pass

        srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Slow)
        threading_t = __import__("threading").Thread(target=srv.serve_forever, daemon=True)
        threading_t.start()
        try:
            b = Budget(0, total=14, clock=FakeClock(0))         # LLM 제한 6초
            t0 = _t.time()
            text, src = explain.explain(self.F, b, f"http://127.0.0.1:{srv.server_port}", "m")
            self.assertEqual(src, "template")
            self.assertLess(_t.time() - t0, 8)
        finally:
            srv.shutdown()

    def test_probe_down_skips_llm_fast(self):
        """Ollama가 꺼져 있으면(확인 실패) 생성 요청을 보내지 않고 바로 고정 문장."""
        import time as _t
        called = []

        def hang_probe(url):
            _t.sleep(10)          # mirrored 네트워크처럼 응답 없이 기다림

        t0 = _t.time()
        text, src = explain.explain(self.F, fresh_budget(), "http://x", "m",
                                    caller=lambda *a: called.append(1) or "x", probe=hang_probe)
        self.assertEqual(src, "template")
        self.assertEqual(called, [])
        self.assertLess(_t.time() - t0, 3)

    def test_ai_used(self):
        seen = {}

        def fake(url, model, prompt, timeout):
            seen["prompt"] = prompt
            return "AWS 키가 새면 남이 내 계정으로 서버를 만들 수 있어요. 지워도 커밋 기록에 남아요."
        text, src = explain.explain(self.F, fresh_budget(), "http://x", "m", caller=fake)
        self.assertEqual(src, "ai")
        self.assertIn("AWS 접근 키: 1건", seen["prompt"])
        self.assertNotIn("diff", seen["prompt"])


class RenderTest(unittest.TestCase):
    def test_found_links_use_full_sha_and_no_path(self):
        a = "abcdef1" + "0" * 33
        b = "abcdef1" + "1" * 33
        ph = hashlib.sha256(b"secret/dir/file.txt").hexdigest()
        fs = [{"rule_label": "AWS 접근 키", "path_hash": ph, "line": 12, "commit": a},
              {"rule_label": "AWS 접근 키", "path_hash": ph, "line": 3, "commit": b},
              {"rule_label": rules.OTHER, "path_hash": None, "line": None, "commit": None}]
        body = render.render_found("o/r", fs, "설명", "ai", "qwen2.5:3b")
        self.assertTrue(body.startswith(render.MARKER))
        self.assertIn(f"https://github.com/o/r/commit/{a}#diff-{ph}R12", body)
        self.assertIn(f"https://github.com/o/r/commit/{b}#diff-{ph}R3", body)
        self.assertIn("위치 확인 불가", body)
        self.assertNotIn("secret/dir", body)
        self.assertIn("위험 3건", body)

    def test_bad_repo(self):
        with self.assertRaises(ValueError):
            render.render_found("o/r)](javascript:", [], "x", "ai", "m")

    def test_clean_and_error(self):
        self.assertIn("탐지 없음", render.render_clean())
        self.assertIn("깨끗하다", render.render_error("timeout"))


class FakeGH:
    def __init__(self, head, comments):
        self.repo = "o/r"
        self.head = head
        self.comments = comments
        self.calls = []

    def request(self, method, path, body=None, timeout=5.0):
        self.calls.append((method, path))
        if body is not None:
            self.last_body = body.get("body")
        if path.startswith("/repos/o/r/pulls/"):
            return {"head": {"sha": self.head}}
        if method == "GET" and "/issues/comments/" in path:          # 댓글 하나 되읽기
            return {"id": int(path.rsplit("/", 1)[1]), "body": getattr(self, "last_body", "")}
        if method == "GET":
            page = int(path.split("&page=")[1])
            return self.comments[(page - 1) * 100: page * 100]
        if method == "DELETE":
            return None
        return {"id": 1}


class CommentTest(unittest.TestCase):
    def test_stale_head_skips(self):
        gh = FakeGH(sha("9"), [])
        self.assertEqual(comment.post_result(gh, "1", sha("8"), "b", fresh_budget()), "stale")
        self.assertTrue(all(c[0] == "GET" for c in gh.calls))   # 쓰기 없음

    def test_paginates_and_updates_only_bot(self):
        others = [{"id": i, "user": {"login": "human"}, "body": render.MARKER + " fake"} for i in range(150)]
        bot = {"id": 999, "user": {"login": "github-actions[bot]"}, "body": render.MARKER + "\nold"}
        gh = FakeGH(sha("1"), others + [bot])
        self.assertEqual(comment.post_result(gh, "1", sha("1"), "b", fresh_budget()), "updated")
        self.assertIn(("PATCH", "/repos/o/r/issues/comments/999"), gh.calls)

    def test_creates_when_missing(self):
        gh = FakeGH(sha("1"), [])
        self.assertEqual(comment.post_result(gh, "1", sha("1"), "b", fresh_budget()), "created")


class RevisionTest(unittest.TestCase):
    """Codex 1차 검수(R1~R5) 반영 확인."""

    def test_r1_too_many_is_error_not_truncated(self):
        item = {"RuleID": "aws-access-token", "File": "a", "Commit": sha("c")}
        with self.assertRaises(ReportError):
            sanitize([dict(item, StartLine=i + 1) for i in range(5001)])
        self.assertEqual(len(sanitize([dict(item, StartLine=i + 1) for i in range(300)])), 300)

    def test_r1_render_counts_all(self):
        fs = [{"rule_label": "AWS 접근 키", "path_hash": None, "line": i + 1, "commit": sha("a")} for i in range(25)]
        body = render.render_found("o/r", fs, "x", "template", "m")
        self.assertIn("위험 25건", body)
        self.assertNotIn("일부만 표시", body)
        fs2 = [dict(fs[0], line=i + 1) for i in range(render.MAX_ROWS + 3)]
        body2 = render.render_found("o/r", fs2, "x", "template", "m")
        self.assertIn("일부만 표시", body2)
        self.assertIn("3건은", body2)

    def test_r5_false_reassurance_dropped(self):
        for bad in ["이 비밀값은 이미 무효이므로 유출되어도 피해가 생기지 않아요.",
                    "테스트용 키라면 큰 위험은 없을 거예요.",
                    "이 키가 유출돼도 실제 피해로 이어질 가능성은 낮아요.",
                    "이 값은 진짜 키가 아닐 수 있어요.",
                    "AWS 계정은 보통 잘 보호되고 있어요."]:          # 피해 방향 아님
            self.assertIsNone(explain.validate(bad), bad)
        ok = "이 키가 새면 남이 AWS 계정으로 서버를 만들어 요금이 청구될 수 있어요."
        self.assertEqual(explain.validate(ok), ok)

    def test_r5_dedupe_keeps_distinct_rules(self):
        a = {"RuleID": "rule-x", "File": "f", "StartLine": 1, "Commit": sha("a")}
        b = dict(a, RuleID="rule-y")                 # 둘 다 '기타 비밀값'으로 매핑
        out = sanitize([a, b, dict(a)])
        self.assertEqual(len(out), 2)
        self.assertNotIn("rule-x", json.dumps(out))

    def test_r5_api_absolute_deadline(self):
        import http.server
        import threading as th
        import time as _t

        class Slow(http.server.BaseHTTPRequestHandler):
            def do_GET(self):
                self.send_response(200)
                self.end_headers()
                try:
                    for _ in range(30):
                        self.wfile.write(b" ")
                        self.wfile.flush()
                        _t.sleep(1)
                except OSError:
                    pass

            def log_message(self, *a):
                pass

        srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Slow)
        th.Thread(target=srv.serve_forever, daemon=True).start()
        try:
            gh = comment.GitHub("t", "o/r", api=f"http://127.0.0.1:{srv.server_port}")
            t0 = _t.time()
            with self.assertRaises(comment.GitHubError):
                gh.request("GET", "/x", timeout=3)
            self.assertLess(_t.time() - t0, 5)
        finally:
            srv.shutdown()

    def test_r5_mark_in_progress_then_known_cid(self):
        bot = {"id": 7, "user": {"login": "github-actions[bot]"}, "body": render.MARKER + "\nold result"}
        gh = FakeGH(sha("1"), [bot])
        cid = comment.mark_in_progress(gh, "1", sha("1"), fresh_budget())
        self.assertEqual(cid, 7)
        self.assertIn("검사 중", gh.last_body)
        n_get = sum(1 for m, p in gh.calls if "/comments?" in p)
        self.assertEqual(comment.post_result(gh, "1", sha("1"), "new", fresh_budget(), cid=cid, known=True), "updated")
        self.assertEqual(sum(1 for m, p in gh.calls if "/comments?" in p), n_get)   # 다시 순회 안 함
        self.assertEqual(gh.last_body, "new")

    def test_r5_post_write_check_even_over_budget(self):
        gh = FakeGH(sha("1"), [])
        orig = gh.request

        def req(method, path, body=None, timeout=5.0):
            r = orig(method, path, body, timeout)
            if method == "POST":
                gh.head = sha("2")
            return r
        gh.request = req
        clk = FakeClock(100)
        over = Budget(0, total=45, clock=clk)
        self.assertEqual(comment.post_result(gh, "1", sha("1"), render.MARKER + "\nx", over), "created-stale")

    def test_r3_advice_sentences_dropped(self):
        for bad in ["키가 노출됐지만 파일을 지웠다면 이제 안전해요. 커밋 기록에 남아요.",
                    "커밋 기록에 남지만 크게 걱정하지 않아도 돼요.",
                    "따라서 이 비밀값은 즉시 삭제하고 신중하게 관리해야 합니다."]:
            self.assertIsNone(explain.validate(bad), bad)
        mixed = ("이 비밀값이 공개되면 남이 AWS 계정으로 데이터를 읽을 수 있어요. "
                 "커밋 기록에도 남아요. 꼭 지워두세요.")
        self.assertEqual(explain.validate(mixed), "이 비밀값이 공개되면 남이 AWS 계정으로 데이터를 읽을 수 있어요.")

    def test_r3_ai_text_gets_fixed_history_note(self):
        text, src = explain.explain([{"rule_label": "AWS 접근 키"}], fresh_budget(), "http://x", "m",
                                    caller=lambda *a: "AWS 키가 새면 남이 내 계정으로 서버를 만들 수 있어요.")
        self.assertEqual(src, "ai")
        self.assertTrue(text.endswith(rules.HISTORY_NOTE))

    def test_r4_pagination_limit_raises(self):
        many = [{"id": i, "user": {"login": "human"}, "body": "x"} for i in range(100 * comment.MAX_PAGES)]
        gh = FakeGH(sha("1"), many)
        with self.assertRaises(comment.GitHubError):
            comment.post_result(gh, "1", sha("1"), "b", fresh_budget())
        self.assertFalse(any(m == "POST" for m, _ in gh.calls))

    def test_r5_lookup_keeps_write_reserve(self):
        clk = FakeClock(0)
        b = Budget(0, total=45, clock=clk)
        clk.t = 38          # 남은 7초
        self.assertEqual(b.for_lookup(), 1)   # 7 - 6
        self.assertEqual(b.for_api(), 5)

    def test_r2_stale_after_write_reported(self):
        gh = FakeGH(sha("1"), [])
        orig = gh.request

        def req(method, path, body=None, timeout=5.0):
            r = orig(method, path, body, timeout)
            if method == "POST":
                gh.head = sha("2")
            return r
        gh.request = req
        self.assertEqual(comment.post_result(gh, "1", sha("1"), render.MARKER + "\nresult", fresh_budget()),
                         "created-stale")
        patches = [c for c in gh.calls if c[0] == "PATCH"]
        self.assertEqual(len(patches), 1)
        self.assertIn("이전 커밋 기준", gh.last_body)

    def test_r6_duplicates_cleaned_oldest_kept(self):
        """포기한 POST가 늦게 처리돼 생긴 중복: 가장 오래된 댓글을 쓰고 나머지는 지운다."""
        bots = [{"id": i, "user": {"login": "github-actions[bot]"}, "body": render.MARKER + "\nx"} for i in (30, 10, 20)]
        gh = FakeGH(sha("1"), bots)
        self.assertEqual(comment.find_bot_comment(gh, "1", fresh_budget()), 10)
        self.assertEqual(sorted(p for m, p in gh.calls if m == "DELETE"),
                         ["/repos/o/r/issues/comments/20", "/repos/o/r/issues/comments/30"])

    def test_r6_timed_out_post_reconciled_not_reposted(self):
        """POST가 시간 초과 → POST를 다시 보내지 않고, 실제로 생긴 댓글을 찾아 PATCH."""
        gh = FakeGH(sha("1"), [])
        orig = gh.request

        def req(method, path, body=None, timeout=5.0):
            if method == "POST":
                gh.calls.append((method, path))
                # 서버에서는 처리됐지만 응답을 못 받음
                gh.comments.append({"id": 55, "user": {"login": "github-actions[bot]"}, "body": body["body"]})
                raise comment.GitHubError("POST deadline")
            return orig(method, path, body, timeout)
        gh.request = req
        self.assertEqual(comment.post_result(gh, "1", sha("1"), render.MARKER + "\nr", fresh_budget()), "reconciled")
        self.assertEqual(sum(1 for m, _ in gh.calls if m == "POST"), 1)
        self.assertIn(("PATCH", "/repos/o/r/issues/comments/55"), gh.calls)

    def test_r6_overwritten_by_late_old_patch_repaired(self):
        """쓰기 뒤 되읽기에서 다른 내용(이전 실행의 늦은 PATCH)이 보이면 한 번 다시 쓴다."""
        bot = {"id": 7, "user": {"login": "github-actions[bot]"}, "body": render.MARKER + "\nold"}
        gh = FakeGH(sha("1"), [bot])
        orig = gh.request

        def req(method, path, body=None, timeout=5.0):
            if method == "GET" and path.endswith("/issues/comments/7"):
                gh.calls.append((method, path))
                return {"id": 7, "body": render.MARKER + "\n옛 커밋 결과"}
            return orig(method, path, body, timeout)
        gh.request = req
        self.assertEqual(comment.post_result(gh, "1", sha("1"), render.MARKER + "\nnew", fresh_budget()),
                         "updated-repaired")
        self.assertEqual(sum(1 for m, _ in gh.calls if m == "PATCH"), 2)
        self.assertEqual(gh.last_body, render.MARKER + "\nnew")

    def test_r3_head_rechecked_after_pagination(self):
        gh = FakeGH(sha("1"), [])
        orig = gh.request

        def req(method, path, body=None, timeout=5.0):
            r = orig(method, path, body, timeout)
            if "/comments?" in path:
                gh.head = sha("2")       # 목록 조회 중 새 커밋
            return r
        gh.request = req
        self.assertEqual(comment.post_result(gh, "1", sha("1"), "b", fresh_budget()), "stale")
        self.assertFalse(any(m in ("POST", "PATCH") for m, _ in gh.calls))


if __name__ == "__main__":
    unittest.main()


class EnvCapTests(unittest.TestCase):
    def test_env_cap_default_and_override(self):
        from kijikimi.budget import env_cap
        with mock.patch.dict(os.environ, {}, clear=False):
            os.environ.pop("KJ_TEST_CAP", None)
            self.assertEqual(env_cap("KJ_TEST_CAP", 20), 20.0)
        with mock.patch.dict(os.environ, {"KJ_TEST_CAP": "150"}):
            self.assertEqual(env_cap("KJ_TEST_CAP", 20), 150.0)
        for bad in ("abc", "0", "-5", "100000", " "):
            with mock.patch.dict(os.environ, {"KJ_TEST_CAP": bad}):
                self.assertEqual(env_cap("KJ_TEST_CAP", 20), 20.0)

    def test_explain_template_mode_skips_llm(self):
        from kijikimi import explain
        from kijikimi.budget import Budget
        called = []
        def caller(*a):
            called.append(a)
            return "x"
        findings = [{"rule_label": "코드에 적힌 기본 비밀값"}]
        with mock.patch.dict(os.environ, {"KIJIKIMI_EXPLAIN": "template"}):
            text, source = explain.explain(findings, Budget(0, total=1e12, clock=lambda: 0), "http://x", "m", caller=caller)
        self.assertEqual(source, "template")
        self.assertEqual(called, [])
