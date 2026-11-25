"""키지킴이 진입점. 워크플로가 노트북에 설치된 이 파일만 실행한다 (PR 쪽 코드는 실행하지 않는다).

로그에는 상태·건수·시간만 찍는다. 경로·키·토큰·예외 메시지는 찍지 않는다.
"""
import os
import re
import sys
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from kijikimi import ai_detect, comment, explain, render, scan  # noqa: E402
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
    gitleaks = env("KIJIKIMI_GITLEAKS", os.path.expanduser("~/bin/gitleaks"))
    llm_url = env("OLLAMA_URL", "http://localhost:11434")
    model = env("KIJIKIMI_MODEL", "qwen2.5:3b")
    dry_run = env("KIJIKIMI_DRY_RUN") == "1"

    if not re.fullmatch(r"[0-9]{1,9}", pr) and not dry_run:
        log("PR 번호 없음 → 종료")
        return 1

    gh = None
    known_cid, known = None, False
    token = env("GITHUB_TOKEN")
    repo_ok = re.fullmatch(r"[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+", repo) is not None
    if not dry_run and token and repo_ok and re.fullmatch(r"[0-9a-f]{40}", head):
        gh = comment.GitHub(token, repo, api=env("GITHUB_API_URL", "https://api.github.com"))
        try:
            known_cid, known = comment.mark_in_progress(gh, pr, head, budget), True
            log(f"in-progress {'marked' if known_cid else 'none'} t={budget.elapsed():.1f}s")
        except comment.GitHubError as e:
            log(f"in-progress 실패: {e}")

    # ① 스캔
    result = scan.run_scan(target, base, head, tmpdir, budget, gitleaks=gitleaks)
    status, findings = result["status"], result["findings"]
    log(f"scan status={status} findings={len(findings)} reason={result['reason']} t={budget.elapsed():.1f}s")

    # ①-2 AI 탐지 (패턴이 놓친 비밀값). gitleaks가 이미 잡은 줄은 건너뛴다.
    ai = None
    if status in ("clean", "found") and env("KIJIKIMI_AI_DETECT", "1") == "1":
        skip = frozenset((f["path_hash"], f["line"]) for f in findings)
        try:
            ai = ai_detect.detect(target, base, head, budget, llm_url, model, skip=skip)
        except Exception:   # AI 쪽 어떤 오류든 댓글은 남긴다 (예외 메시지는 찍지 않음)
            ai = {"status": "skipped", "findings": [], "reason": "llm", "truncated": False}
        log(f"ai status={ai['status']} findings={len(ai['findings'])} reason={ai['reason']} t={budget.elapsed():.1f}s")

    # ②③ 댓글 본문
    if status == "found":
        why, source = explain.explain(findings, budget, llm_url, model)
        log(f"explain source={source} t={budget.elapsed():.1f}s")
        body = render.render_found(repo, findings, why, source, model, timing=budget.elapsed(), pr=pr, ai=ai)
    elif status == "clean":
        body = render.render_clean(timing=budget.elapsed(), repo=repo, pr=pr, ai=ai)
    else:
        body = render.render_error(result["reason"], timing=budget.elapsed())

    if re.fullmatch(r"[0-9a-f]{40}", head):
        body += f"\n\n<sub>검사한 커밋: `{head[:7]}` (새 커밋을 올리면 이 댓글이 갱신돼요)</sub>"

    if dry_run:
        print(body)
        log(f"dry-run 끝 t={budget.elapsed():.1f}s")
        return 0

    # ④ 댓글
    if not token or not repo_ok:
        log("토큰 또는 저장소 정보 없음 → 댓글 생략")
        return 1
    if gh is None:
        gh = comment.GitHub(token, repo, api=env("GITHUB_API_URL", "https://api.github.com"))
    try:
        outcome = comment.post_result(gh, pr, head, body, budget, cid=known_cid, known=known)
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
    if ai and ai["findings"] and env("KIJIKIMI_FAIL_ON_REVIEW", "0") == "1":
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
