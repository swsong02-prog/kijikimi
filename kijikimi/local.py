"""로컬(작성 단계) 검사: 커밋하기 전에 PR 검사와 같은 규칙으로 먼저 걸러 준다.

1차(이 파일, 권고) → 2차(PR 필수 상태 검사, 강제). 두 단계는 같은 gitleaks 설정과 같은 우회 방지 플래그를 쓰지만
검사 범위가 다르다. 여기서는 (a) staged 변경과 (b) 아직 push하지 않은 커밋만 본다. 최종 판정은 PR 검사다.

출력에는 비밀값 원문도, 파일 경로 원문도 넣지 않는다 (파일 이름에 비밀값이 들어 있을 수 있음).
경로는 SHA-256 앞 12자로만 보여 주고, 사람이 터미널에서 직접 볼 때만 --show-paths로 경로를 표시한다.

종료 코드 (여러 상태가 겹치면 2 > 1 > 4 > 5 > 3 > 0):
  0 깨끗 (요청한 검사 모두 완료)
  2 규칙 탐지 → 커밋 중단
  1 오류 또는 검사 미완료 (gitleaks 실행 불가, linked worktree 등)
  4 --ai 요청했으나 AI 검사 미완료 (Ollama 없음, 응답 이상, 후보 상한 초과로 일부 미검사)
  5 staged는 깨끗하나 비교할 원격 브랜치가 없어 커밋 이력 미검사
  3 규칙은 깨끗하고 AI만 "검토 필요"
"""
import argparse
import hashlib
import json
import os
import shutil
import subprocess
import sys
import tempfile
import time

from . import ai_detect, rules, scan
from .budget import Budget
from .sanitize import ReportError, sanitize

EXIT_CLEAN, EXIT_ERROR, EXIT_FOUND, EXIT_REVIEW, EXIT_AI_INCOMPLETE, EXIT_NO_HISTORY = 0, 1, 2, 3, 4, 5
PRECEDENCE = [EXIT_FOUND, EXIT_ERROR, EXIT_AI_INCOMPLETE, EXIT_NO_HISTORY, EXIT_REVIEW, EXIT_CLEAN]
GIT_TIMEOUT_S = 10
ALT_GIT_ENV = ("GIT_INDEX_FILE", "GIT_DIR", "GIT_WORK_TREE", "GIT_OBJECT_DIRECTORY", "GIT_ALTERNATE_OBJECT_DIRECTORIES")
TOO_BIG = object()   # staged diff가 상한 초과 (빈 diff와 구분)

ACTION_STAGED_ONLY = [
    "이번에 검사한 범위(staged + push 안 한 커밋)에서는 커밋 이력에서 발견되지 않았어요.",
    "1. 같은 키를 예전에 커밋·push했거나 채팅·문서·다른 저장소에 붙여 넣은 적이 있다면, 먼저 폐기·재발급하세요.",
    "   확실하지 않으면 폐기·재발급하는 쪽이 안전해요.",
    "2. 값을 코드에서 빼서 .env 파일이나 서버 환경변수로 옮기세요.",
    "3. .env가 .gitignore에 들어 있는지 확인한 뒤 다시 git add 하세요.",
]

ACTION = [
    "1. 이 키를 발급한 곳(클라우드 콘솔·서비스 설정)에서 바로 폐기하고 새로 발급하세요. 파일에서 지우는 것만으로는 부족해요.",
    "2. 새 키는 코드가 아니라 .env 파일이나 서버 환경변수에 넣으세요.",
    "3. .env가 .gitignore에 들어 있는지 확인한 뒤 다시 커밋하세요.",
]


def _git_env():
    env = {k: v for k, v in os.environ.items() if not k.startswith("GIT_")}
    env["GIT_CONFIG_NOSYSTEM"] = "1"
    env["GIT_TERMINAL_PROMPT"] = "0"
    return env


def _git_rc(repo, args, timeout=GIT_TIMEOUT_S):
    """(종료 코드, 출력). 실행 자체가 실패(없음·시간 초과)하면 (None, None)."""
    cmd = ["git", "--git-dir", os.path.join(repo, ".git"), "--work-tree", repo,
           "-c", "core.quotepath=false", "-c", "core.fsmonitor=false"] + args
    try:
        p = subprocess.run(cmd, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                           env=_git_env(), timeout=timeout)
    except (OSError, subprocess.TimeoutExpired):
        return None, None
    return p.returncode, p.stdout


def _git(repo, args, timeout=GIT_TIMEOUT_S):
    """git 명령 실행. 실패하면 None. 출력은 메모리에서만 다룬다."""
    cmd = ["git", "--git-dir", os.path.join(repo, ".git"), "--work-tree", repo,
           "-c", "core.quotepath=false", "-c", "core.fsmonitor=false"] + args
    try:
        p = subprocess.run(cmd, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                           env=_git_env(), timeout=timeout)
    except (OSError, subprocess.TimeoutExpired):
        return None
    if p.returncode != 0:
        return None
    return p.stdout


def check_repo(repo):
    """일반 저장소만 받는다. .git이 파일(linked worktree)이거나 링크면 거부."""
    git_dir = os.path.join(repo, ".git")
    if os.path.islink(git_dir):
        return "link"
    if os.path.isfile(git_dir):
        return "worktree"
    if not os.path.isdir(git_dir):
        return "not_repo"
    return None


def build_staged_command(gitleaks, repo):
    """scan.build_command와 같은 설정·우회 방지 플래그. 범위만 --staged.

    검사 대상은 작업 트리가 아니라 .git 폴더다. 작업 트리를 넘기면 저장소의 .gitleaksignore로
    탐지를 숨길 수 있다 (2026-11-27 gitleaks 8.30.1로 확인).
    """
    prefix = list(gitleaks) if isinstance(gitleaks, (list, tuple)) else [gitleaks]
    return prefix + [
        "git", "--staged",
        "--redact", "--no-banner", "--no-color",
        "--log-level", "error",
        "--exit-code", "2",
        "--config", scan.FIXED_CONFIG,
        "--gitleaks-ignore-path", scan.EMPTY_IGNORE_DIR,
        "--ignore-gitleaks-allow",
        "--report-format", "json",
        "--report-path", "-",
        os.path.join(os.path.abspath(repo), ".git"),
    ]


def scan_staged(repo, tmpdir, timeout, gitleaks="gitleaks"):
    """결과 형식은 scan.run_scan과 같다."""
    workdir = tempfile.mkdtemp(prefix=scan.WORKDIR_PREFIX, dir=tmpdir)
    # git diff(_git)와 같은 Git 환경으로 맞춘다: GIT_* 변수를 넘기지 않는다
    env = {k: v for k, v in os.environ.items() if not k.startswith(("GITLEAKS_", "GIT_"))}
    try:
        try:
            proc = subprocess.Popen(build_staged_command(gitleaks, repo), cwd=workdir, env=env,
                                    stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL)
        except OSError:
            return scan._result("error", reason="exec")
        try:
            out, _ = proc.communicate(timeout=timeout)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.communicate()
            return scan._result("error", reason="timeout")
        if proc.returncode == 0:
            return scan._result("clean")
        if proc.returncode != 2 or len(out) > scan.MAX_REPORT_BYTES:
            return scan._result("error", reason="exec" if proc.returncode != 2 else "report")
        try:
            findings = sanitize(json.loads(out.decode("utf-8")))
        except (ValueError, ReportError):
            return scan._result("error", reason="report")
        finally:
            out = None
        if not findings:
            return scan._result("error", reason="report")
        return scan._result("found", findings)
    finally:
        shutil.rmtree(workdir, ignore_errors=True)


def history_range(repo):
    """(base, head) 또는 이유 문자열. 아직 push하지 않은 커밋 범위를 고른다.

    upstream이 있으면 그것과의 merge-base, 없으면 origin/main. 둘 다 없으면 "no_base".
    커밋이 하나도 없으면 "no_commits" (검사할 이력이 없음 = 완료로 본다).
    git 실행 실패·시간 초과·저장소 이상은 "error" (검사 미완료).
    """
    rc, head = _git_rc(repo, ["rev-parse", "--verify", "-q", "HEAD"])
    if rc == 1 and not head:
        # -q --verify는 HEAD가 없을 때만 1. 브랜치가 실제로 '아직 태어나지 않은' 상태인지 한 번 더 확인
        rc2, _ = _git_rc(repo, ["symbolic-ref", "-q", "HEAD"])
        return "no_commits" if rc2 == 0 else "error"
    if rc != 0 or not head:
        return "error"
    head = head.decode().strip()
    for ref in ("@{upstream}", "refs/remotes/origin/main"):
        mb = _git(repo, ["merge-base", "HEAD", ref])
        if mb is not None:
            return mb.decode().strip(), head
    return "no_base"


def staged_diff(repo):
    out = _git(repo, ["-c", "diff.noprefix=false", "diff", "--cached", "--no-color", "--no-ext-diff",
                      "--no-textconv", "--no-renames", "--diff-filter=AM", f"-U{ai_detect.CONTEXT}", "--"])
    if out is None:
        return None
    if len(out) > ai_detect.MAX_DIFF_BYTES:
        return TOO_BIG
    return out.decode("utf-8", errors="replace")


def path_map(repo, base=None, head=None):
    """--show-paths용 {path_hash: 경로}. 사람이 터미널에서 볼 때만 쓴다."""
    # 이력은 순(net) diff가 아니라 커밋마다 바뀐 경로를 모은다 (나중 커밋에서 지운 파일도 포함)
    args = (["diff", "--cached", "--name-only", "-z"] if base is None
            else ["log", "--name-only", "--format=", "-z", "--diff-merges=remerge", f"{base}..{head}"])
    out = _git(repo, args)
    if not out:
        return {}
    m = {}
    for p in out.decode("utf-8", errors="replace").split("\0"):
        if p:
            m[hashlib.sha256(p.encode("utf-8")).hexdigest()] = p
    return m


def decide(codes):
    for c in PRECEDENCE:
        if c in codes:
            return c
    return EXIT_CLEAN


def run(repo, use_ai=False, show_paths=False, gitleaks="gitleaks", llm_url="http://localhost:11434",
        model="qwen2.5:3b", ai_caller=ai_detect.call_ollama_json, out=print, budget_s=60.0):
    repo = os.path.abspath(repo)
    codes = set()
    lines = ["[키지킴이 로컬 검사] 같은 규칙으로 먼저 걸러 줘요. 최종 판정은 PR 검사예요."]

    bad = check_repo(repo)
    if not bad and any(os.environ.get(k) for k in ALT_GIT_ENV):
        bad = "alt_env"   # 대체 index·git 폴더를 가리키면 gitleaks와 diff가 다른 내용을 볼 수 있다
    if bad:
        msg = {"worktree": "linked worktree는 아직 지원하지 않아요 (검사 미완료).",
               "link": ".git이 링크라 검사하지 않았어요 (검사 미완료).",
               "not_repo": "Git 저장소가 아니에요 (검사 미완료).",
               "alt_env": "GIT_INDEX_FILE 같은 Git 환경변수가 설정돼 있어 검사하지 않았어요 (검사 미완료)."}[bad]
        out("\n".join(lines + ["- " + msg, "결과: 검사 미완료 (종료 코드 1). 깨끗하다는 뜻이 아니에요."]))
        return EXIT_ERROR

    budget = Budget(time.time(), total=budget_s)
    tmpdir = tempfile.gettempdir()
    findings = []   # (출처, finding)

    # (a) staged
    st = scan_staged(repo, tmpdir, timeout=budget.for_step(scan.GITLEAKS_TIMEOUT_CAP_S), gitleaks=gitleaks)
    if st["status"] == "error":
        codes.add(EXIT_ERROR)
        lines.append(f"- staged 검사: 실행 실패({st['reason']}) → 검사 미완료")
    else:
        lines.append(f"- staged 검사: {'탐지 ' + str(len(st['findings'])) + '건' if st['findings'] else '깨끗'}")
        findings += [("staged", f) for f in st["findings"]]

    # (b) 아직 push하지 않은 커밋
    rng = history_range(repo)
    hist_base = None
    history_ok = False   # push 안 한 커밋 이력 검사를 실제로 끝냈는지
    if rng == "error":
        codes.add(EXIT_ERROR)
        lines.append("- 커밋 이력: HEAD를 읽지 못해 이력 검사 실패 → 검사 미완료")
    elif rng == "no_commits":
        history_ok = True
        lines.append("- 커밋 이력: 아직 커밋이 없어 검사할 이력 없음")
    elif rng == "no_base":
        codes.add(EXIT_NO_HISTORY)
        lines.append("- 커밋 이력: 비교할 원격 브랜치(upstream·origin/main)가 없어 이력 미검사")
    else:
        base, head = rng
        if base == head:
            history_ok = True
            lines.append("- 커밋 이력: push하지 않은 커밋 없음")
        else:
            hist_base = (base, head)
            hs = scan.run_scan(repo, base, head, tmpdir, budget, gitleaks=gitleaks)
            if hs["status"] == "error":
                codes.add(EXIT_ERROR)
                lines.append(f"- 커밋 이력({base[:7]}..{head[:7]}): 실행 실패({hs['reason']}) → 검사 미완료")
            else:
                history_ok = True
                lines.append(f"- 커밋 이력({base[:7]}..{head[:7]}): "
                             f"{'탐지 ' + str(len(hs['findings'])) + '건' if hs['findings'] else '깨끗'}")
                findings += [("commit", f) for f in hs["findings"]]

    if findings:
        codes.add(EXIT_FOUND)

    # (c) 로컬 AI (staged 변경만, 선택)
    ai_findings = []
    if use_ai:
        diff = staged_diff(repo)
        if diff is None:
            ai = {"status": "skipped", "reason": "diff", "findings": [], "truncated": False}
        elif diff is TOO_BIG:
            ai = {"status": "skipped", "reason": "too_big", "findings": [], "truncated": False}
        elif not diff.strip():
            ai = {"status": "ok", "reason": None, "findings": [], "truncated": False}
        else:
            skip = frozenset((f["path_hash"], f["line"]) for src, f in findings if src == "staged")
            try:
                ai = ai_detect.detect(repo, None, None, budget, llm_url, model, skip=skip,
                                      caller=ai_caller, diff_text=diff)
            except Exception:
                ai = {"status": "skipped", "reason": "llm", "findings": [], "truncated": False}
        if ai["status"] != "ok":
            codes.add(EXIT_AI_INCOMPLETE)
            lines.append(f"- AI 검사(staged): 미완료({ai['reason']})")
        elif ai.get("truncated"):
            codes.add(EXIT_AI_INCOMPLETE)
            lines.append(f"- AI 검사(staged): 후보가 많아 일부만 검사함 → 미완료 (검토 필요 {len(ai['findings'])}건)")
        else:
            lines.append(f"- AI 검사(staged): {'검토 필요 ' + str(len(ai['findings'])) + '건' if ai['findings'] else '깨끗'}")
        ai_findings = ai["findings"]
        if ai_findings:
            codes.add(EXIT_REVIEW)

    # 상세
    paths = {}
    if show_paths and (findings or ai_findings):
        paths.update(path_map(repo))
        if hist_base:
            paths.update(path_map(repo, *hist_base))

    def where(f):
        loc = paths.get(f["path_hash"]) if show_paths else None
        return loc if loc else f"파일#{(f['path_hash'] or '?')[:12]}"

    if findings:
        lines.append("")
        lines.append("규칙 탐지 (커밋 중단):")
        for n, (src, f) in enumerate(findings, 1):
            s = "staged" if src == "staged" else f"커밋 {(f.get('commit') or '?')[:7]}"
            lines.append(f"  {n}. {f['rule_label']} · {where(f)} {f['line'] or '?'}번째 줄 · {s}")
        lines.append("")
        labels = [f["rule_label"] for _, f in findings]
        if history_ok and all(src == "staged" for src, _ in findings):
            # 아직 커밋 전: "이미 새어 나갔다"는 이력 문장은 빼고 위험 설명만 쓴다
            lines.append(rules.fixed_why(labels).replace(rules.HISTORY_NOTE, "").strip())
            lines += ACTION_STAGED_ONLY
        else:
            lines.append(rules.fixed_why(labels))
            lines += ACTION
    if ai_findings:
        lines.append("")
        lines.append("AI 검토 필요 (직접 열어 확인하세요):")
        for n, f in enumerate(ai_findings, 1):
            lines.append(f"  {n}. {f['kind_text']} · {where(f)} {f['line']}번째 줄")

    code = decide(codes)
    meaning = {EXIT_CLEAN: "깨끗", EXIT_FOUND: "비밀값 탐지 → 커밋하지 마세요", EXIT_ERROR: "검사 미완료",
               EXIT_AI_INCOMPLETE: "AI 검사 미완료", EXIT_NO_HISTORY: "커밋 이력 미검사",
               EXIT_REVIEW: "규칙은 깨끗, AI 검토 필요"}[code]
    lines.append("")
    lines.append(f"결과: {meaning} (종료 코드 {code})")
    out("\n".join(lines))
    return code


def main(argv=None):
    ap = argparse.ArgumentParser(description="키지킴이 로컬 검사 (커밋 전, staged + push 안 한 커밋)")
    ap.add_argument("repo", nargs="?", default=".")
    ap.add_argument("--ai", action="store_true", help="로컬 Ollama로 staged 변경 추가 검사")
    ap.add_argument("--show-paths", action="store_true", help="파일 경로 표시 (사람이 직접 볼 때만)")
    a = ap.parse_args(argv)
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(encoding="utf-8")
    env = os.environ.get
    return run(a.repo, use_ai=a.ai, show_paths=a.show_paths,
               gitleaks=env("KIJIKIMI_GITLEAKS") or "gitleaks",
               llm_url=env("OLLAMA_URL") or "http://localhost:11434",
               model=env("KIJIKIMI_MODEL") or "qwen2.5:3b")
