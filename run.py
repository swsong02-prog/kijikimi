"""키지킴이 진입점. 워크플로가 노트북에 설치된 이 파일만 실행한다 (PR 쪽 코드는 실행하지 않는다).

로그에는 상태·건수·시간만 찍는다. 경로·키·토큰·예외 메시지는 찍지 않는다.
"""
import os
import re
import sys
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from kijikimi import comment, explain, render, scan  # noqa: E402
from kijikimi.budget import Budget  # noqa: E402


def log(msg):
    print(f"[kijikimi] {msg}", flush=True)


def env(name, default=None):
    v = os.environ.get(name)
    return v if v not in (None, "") else default


def main():
    try:
        start = float(env("KJ_START", time.time()))
    except ValueError:
        start = time.time()
    budget = Budget(start, total=float(env("KIJIKIMI_BUDGET_S", 45)))

    repo = env("GITHUB_REPOSITORY", "")
    pr = env("PR_NUMBER", "")
    base = env("BASE_SHA", "")
    head = env("HEAD_SHA", "")
    target = env("KIJIKIMI_TARGET", "target")
    tmpdir = env("RUNNER_TEMP", "/tmp")
    tag = f"{env('GITHUB_RUN_ID', '0')}-{env('GITHUB_RUN_ATTEMPT', '0')}"
    gitleaks = env("KIJIKIMI_GITLEAKS", os.path.expanduser("~/bin/gitleaks"))
    llm_url = env("OLLAMA_URL", "http://localhost:11434")
    model = env("KIJIKIMI_MODEL", "qwen2.5:3b")
    dry_run = env("KIJIKIMI_DRY_RUN") == "1"

    if not re.fullmatch(r"[0-9]{1,9}", pr) and not dry_run:
        log("PR 번호 없음 → 종료")
        return 1
    if not re.fullmatch(r"[0-9]{1,9}", re.sub(r"\D", "", tag)):
        tag = "0-0"

    # ① 스캔
    result = scan.run_scan(target, base, head, tmpdir, tag, budget, gitleaks=gitleaks)
    status, findings = result["status"], result["findings"]
    log(f"scan status={status} findings={len(findings)} reason={result['reason']} t={budget.elapsed():.1f}s")

    # ②③ 댓글 본문
    if status == "found":
        why, source = explain.explain(findings, budget, llm_url, model)
        log(f"explain source={source} t={budget.elapsed():.1f}s")
        body = render.render_found(repo, findings, why, source, model, timing=budget.elapsed())
    elif status == "clean":
        body = render.render_clean(timing=budget.elapsed())
    else:
        body = render.render_error(result["reason"], timing=budget.elapsed())

    if re.fullmatch(r"[0-9a-f]{40}", head):
        body += f"\n\n<sub>검사한 커밋: `{head[:7]}` (새 커밋을 올리면 이 댓글이 갱신돼요)</sub>"

    if dry_run:
        print(body)
        log(f"dry-run 끝 t={budget.elapsed():.1f}s")
        return 0

    # ④ 댓글
    token = env("GITHUB_TOKEN")
    if not token or not re.fullmatch(r"[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+", repo):
        log("토큰 또는 저장소 정보 없음 → 댓글 생략")
        return 1
    gh = comment.GitHub(token, repo, api=env("GITHUB_API_URL", "https://api.github.com"))
    try:
        outcome = comment.post_result(gh, pr, head, body, budget)
    except comment.GitHubError as e:
        log(f"댓글 실패: {e}")
        return 1
    log(f"comment {outcome} t={budget.elapsed():.1f}s")
    if budget.over():
        log(f"P1 초과({budget.elapsed():.0f}초)")

    if status == "error":
        return 1
    if status == "found" and env("KIJIKIMI_FAIL_ON_FOUND", "1") == "1":
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
