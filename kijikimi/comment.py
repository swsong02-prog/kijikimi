"""④ PR 댓글 작성·갱신 (GitHub REST API, 표준 라이브러리만)."""
import json
import urllib.error
import urllib.request

from .budget import DeadlineExceeded, call_with_deadline
from .render import MARKER

BOT_LOGIN = "github-actions[bot]"
PER_PAGE = 100
MAX_PAGES = 50
MAX_RESPONSE_BYTES = 2_000_000


class GitHubError(Exception):
    """메시지에 토큰·응답 본문을 담지 않는다."""


class GitHub:
    def __init__(self, token, repo, api="https://api.github.com"):
        self._token = token
        self.repo = repo
        self.api = api.rstrip("/")

    def request(self, method, path, body=None, timeout=5.0):
        data = json.dumps(body).encode("utf-8") if body is not None else None
        req = urllib.request.Request(self.api + path, data=data, method=method)
        req.add_header("Authorization", f"Bearer {self._token}")
        req.add_header("Accept", "application/vnd.github+json")
        req.add_header("X-GitHub-Api-Version", "2022-11-28")
        req.add_header("User-Agent", "kijikimi-bot")
        if data is not None:
            req.add_header("Content-Type", "application/json")
        def do():
            with urllib.request.urlopen(req, timeout=timeout) as resp:
                return resp.read(MAX_RESPONSE_BYTES + 1)
        try:
            raw = call_with_deadline(do, (), timeout)      # 소켓 단위가 아닌 요청 전체 마감
            if len(raw) > MAX_RESPONSE_BYTES:
                raise GitHubError(f"{method} response too large")
        except GitHubError:
            raise
        except DeadlineExceeded:
            raise GitHubError(f"{method} deadline") from None
        except urllib.error.HTTPError as e:
            raise GitHubError(f"{method} HTTP {e.code}") from None
        except Exception:
            raise GitHubError(f"{method} network error") from None
        return json.loads(raw.decode("utf-8")) if raw else None


def current_head(gh, pr, budget):
    data = gh.request("GET", f"/repos/{gh.repo}/pulls/{pr}", timeout=budget.for_lookup())
    return data["head"]["sha"]


def find_bot_comment(gh, pr, budget):
    for page in range(1, MAX_PAGES + 1):
        items = gh.request(
            "GET",
            f"/repos/{gh.repo}/issues/{pr}/comments?per_page={PER_PAGE}&page={page}",
            timeout=budget.for_lookup(),
        ) or []
        for c in items:
            if (c.get("user") or {}).get("login") == BOT_LOGIN and (c.get("body") or "").startswith(MARKER):
                return c["id"]
        if len(items) < PER_PAGE:
            return None
        if budget.remaining() < 6:
            # 다 못 봤는데 새 댓글을 만들면 중복이 생긴다 → 명시적 실패
            raise GitHubError("comment pagination over budget")
    # 끝까지 못 봤는데 새 댓글을 만들면 중복이 생긴다 → 실패로 처리
    raise GitHubError("comment pagination limit")


IN_PROGRESS = ("### 키지킴이: 최신 커밋 `{short}` 검사 중이에요\n\n"
               "이전 검사 결과는 지난 커밋 기준이라 내렸어요. 몇 분이 지나도 이대로면 Actions에서 실패한 실행을 확인해 주세요.")


def mark_in_progress(gh, pr, head_sha, budget):
    """검사 시작 시 기존 봇 댓글을 '검사 중'으로 바꾼다. 기존 댓글 id(없으면 None)를 돌려준다.

    새 실행이 시작되면 이전 결과는 더 이상 최신처럼 보이지 않는다. 이 실행이 나중에 실패·취소돼도
    댓글에는 '검사 중'(또는 실패 안내)이 남지, 지난 커밋 결과가 최신처럼 남지 않는다.
    """
    cid = find_bot_comment(gh, pr, budget)
    if cid is not None:
        body = MARKER + "\n\n" + IN_PROGRESS.format(short=head_sha[:7])
        gh.request("PATCH", f"/repos/{gh.repo}/issues/comments/{cid}", {"body": body}, timeout=budget.for_lookup())
    return cid


def post_result(gh, pr, head_sha, body, budget, cid=None, known=False):
    """반환: "stale"(더 새 커밋이 있어 안 씀) / "updated" / "created" / "updated-stale"·"created-stale".

    순서: (시작 시 mark_in_progress) → 쓰기 직전 HEAD 확인 → 쓰기 → 쓰기 뒤 HEAD 확인(항상).
    같은 PR 실행은 concurrency 그룹으로 직렬화되고, 다음 실행은 시작하자마자 이 댓글을 '검사 중'으로 바꾼다.
    known=True면 cid는 mark_in_progress가 찾은 값이라 다시 페이지를 돌지 않는다.
    """
    if not known:
        cid = find_bot_comment(gh, pr, budget)
    if current_head(gh, pr, budget) != head_sha:      # 쓰기 직전 확인
        return "stale"
    if cid is not None:
        gh.request("PATCH", f"/repos/{gh.repo}/issues/comments/{cid}", {"body": body}, timeout=budget.for_api())
        outcome = "updated"
    else:
        created = gh.request("POST", f"/repos/{gh.repo}/issues/{pr}/comments", {"body": body}, timeout=budget.for_api())
        cid = (created or {}).get("id")
        outcome = "created"
    try:
        if current_head(gh, pr, budget) != head_sha and cid is not None:
            gh.request("PATCH", f"/repos/{gh.repo}/issues/comments/{cid}", {"body": stale_body(body)},
                       timeout=budget.for_api())
            outcome += "-stale"
    except GitHubError:
        pass   # 이 경우에도 다음 실행이 시작하자마자 '검사 중'으로 바꾼다
    return outcome


STALE_NOTE = ("> **이 결과는 이전 커밋 기준이에요.** 검사하는 사이 새 커밋이 올라왔어요. "
              "새 커밋 검사가 끝나면 이 댓글이 바뀌어요. 계속 이대로면 Actions에서 다시 실행해 주세요.")


def stale_body(body):
    if body.startswith(MARKER):
        return MARKER + "\n\n" + STALE_NOTE + body[len(MARKER):]
    return MARKER + "\n\n" + STALE_NOTE + "\n\n" + body
