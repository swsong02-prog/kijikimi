"""④ PR 댓글 작성·갱신 (GitHub REST API, 표준 라이브러리만)."""
import json
import urllib.error
import urllib.request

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
        try:
            with urllib.request.urlopen(req, timeout=timeout) as resp:
                raw = resp.read(MAX_RESPONSE_BYTES + 1)
                if len(raw) > MAX_RESPONSE_BYTES:
                    raise GitHubError(f"{method} response too large")
        except GitHubError:
            raise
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
    # 끝까지 못 봤는데 새 댓글을 만들면 중복이 생긴다 → 실패로 처리
    raise GitHubError("comment pagination limit")


def post_result(gh, pr, head_sha, body, budget):
    """반환: "stale"(더 새 커밋이 있어 안 씀) / "updated" / "created" / "updated-stale"·"created-stale".

    순서 보장은 워크플로의 concurrency 그룹(같은 PR은 한 번에 하나, 새 실행은 이전 실행이 끝난 뒤 시작)이
    맡는다. 여기서는 쓰기 전·후로 HEAD를 확인하고, 댓글 본문에 검사한 커밋을 적어 어느 커밋 결과인지 보이게 한다.
    """
    if current_head(gh, pr, budget) != head_sha:
        return "stale"
    cid = find_bot_comment(gh, pr, budget)
    if current_head(gh, pr, budget) != head_sha:      # 댓글 목록을 보는 사이 새 커밋이 왔는지 쓰기 직전에 다시 확인
        return "stale"
    if cid is not None:
        gh.request("PATCH", f"/repos/{gh.repo}/issues/comments/{cid}", {"body": body}, timeout=budget.for_api())
        outcome = "updated"
    else:
        created = gh.request("POST", f"/repos/{gh.repo}/issues/{pr}/comments", {"body": body}, timeout=budget.for_api())
        cid = (created or {}).get("id")
        outcome = "created"
    if budget.over():
        return outcome          # 예산 초과 시 쓰기 뒤 확인은 생략 (결과는 이미 남겼음)
    try:
        if current_head(gh, pr, budget) != head_sha and cid is not None:
            # 쓰는 사이 새 커밋이 들어옴. 다음 실행이 실패해도 이 결과가 최신처럼 보이지 않게 표시해 둔다.
            gh.request("PATCH", f"/repos/{gh.repo}/issues/comments/{cid}", {"body": stale_body(body)},
                       timeout=budget.for_api())
            outcome += "-stale"
    except GitHubError:
        pass
    return outcome


STALE_NOTE = ("> **이 결과는 이전 커밋 기준이에요.** 검사하는 사이 새 커밋이 올라왔어요. "
              "새 커밋 검사가 끝나면 이 댓글이 바뀌어요. 계속 이대로면 Actions에서 다시 실행해 주세요.")


def stale_body(body):
    if body.startswith(MARKER):
        return MARKER + "\n\n" + STALE_NOTE + body[len(MARKER):]
    return MARKER + "\n\n" + STALE_NOTE + "\n\n" + body
