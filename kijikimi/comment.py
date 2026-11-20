"""④ PR 댓글 작성·갱신 (GitHub REST API, 표준 라이브러리만)."""
import json
import urllib.error
import urllib.request

from .render import MARKER

BOT_LOGIN = "github-actions[bot]"
PER_PAGE = 100
MAX_PAGES = 30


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
                raw = resp.read()
        except urllib.error.HTTPError as e:
            raise GitHubError(f"{method} HTTP {e.code}") from None
        except Exception:
            raise GitHubError(f"{method} network error") from None
        return json.loads(raw.decode("utf-8")) if raw else None


def current_head(gh, pr, budget):
    data = gh.request("GET", f"/repos/{gh.repo}/pulls/{pr}", timeout=budget.for_api())
    return data["head"]["sha"]


def find_bot_comment(gh, pr, budget):
    for page in range(1, MAX_PAGES + 1):
        items = gh.request(
            "GET",
            f"/repos/{gh.repo}/issues/{pr}/comments?per_page={PER_PAGE}&page={page}",
            timeout=budget.for_api(),
        ) or []
        for c in items:
            if (c.get("user") or {}).get("login") == BOT_LOGIN and (c.get("body") or "").startswith(MARKER):
                return c["id"]
        if len(items) < PER_PAGE:
            return None
    return None


def post_result(gh, pr, head_sha, body, budget):
    """반환: "stale"(더 새 커밋이 있어 안 씀) / "updated" / "created"."""
    if current_head(gh, pr, budget) != head_sha:
        return "stale"
    cid = find_bot_comment(gh, pr, budget)
    if cid is not None:
        gh.request("PATCH", f"/repos/{gh.repo}/issues/comments/{cid}", {"body": body}, timeout=budget.for_api())
        return "updated"
    gh.request("POST", f"/repos/{gh.repo}/issues/{pr}/comments", {"body": body}, timeout=budget.for_api())
    return "created"
