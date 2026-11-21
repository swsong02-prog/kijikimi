"""① gitleaks 실행 → sanitize를 한 프로세스에서 끝낸다.

raw 보고서는 디스크에 쓰지 않는다 (`--report-path -` → 파이프 → 메모리). 그래서 실행이 취소·강제 종료돼도
파일 이름 등 보고서 내용이 러너 임시폴더에 남지 않는다.

결과: {"status": "clean"|"found"|"error", "findings": [...], "reason": None|"timeout"|"exec"|"report"|"input"}
"""
import glob
import json
import os
import re
import shutil
import subprocess
import tempfile
import time

from .sanitize import ReportError, sanitize

HERE = os.path.dirname(os.path.abspath(__file__))
FIXED_CONFIG = os.path.join(HERE, "gitleaks.toml")
EMPTY_IGNORE_DIR = os.path.join(HERE, "empty-ignore")
HEX40 = re.compile(r"^[0-9a-f]{40}$")
GITLEAKS_TIMEOUT_CAP_S = 15
STALE_AFTER_S = 600   # 이보다 오래된 kijikimi-* 임시 폴더만 이전 중단 실행의 잔여물로 보고 지운다
WORKDIR_PREFIX = "kijikimi-"
MAX_REPORT_BYTES = 50_000_000


def _result(status, findings=None, reason=None):
    return {"status": status, "findings": findings or [], "reason": reason}


def cleanup_stale_workdirs(tmpdir, now=None):
    """다른 실행이 쓰고 있을 수 있으므로 STALE_AFTER_S보다 오래된 폴더만 지운다."""
    now = time.time() if now is None else now
    for p in glob.glob(os.path.join(tmpdir, WORKDIR_PREFIX + "*")):
        try:
            if os.path.isdir(p) and now - os.path.getmtime(p) > STALE_AFTER_S:
                shutil.rmtree(p, ignore_errors=True)
        except OSError:
            pass


def build_command(gitleaks, repo_dir, base, head):
    """gitleaks는 실행 파일 경로(str) 또는 명령 접두어(list, 테스트용)."""
    prefix = list(gitleaks) if isinstance(gitleaks, (list, tuple)) else [gitleaks]
    return prefix + [
        "git",
        "--redact",
        "--no-banner",
        "--no-color",
        "--log-level", "error",
        "--exit-code", "2",
        "--config", FIXED_CONFIG,
        "--gitleaks-ignore-path", EMPTY_IGNORE_DIR,
        "--ignore-gitleaks-allow",
        "--report-format", "json",
        "--report-path", "-",
        # 머지 커밋도 검사한다. remerge: 자동 머지 결과와 실제 머지 결과의 차이(=충돌 해결 때 손으로 넣은 내용)만 본다.
        # first-parent는 기본 브랜치에서 따라 들어온 예전 키까지 이번 PR 탓으로 돌리므로 쓰지 않는다 (git 2.36 이상 필요).
        f"--log-opts=--diff-merges=remerge {base}..{head}",
        # 작업 트리가 아니라 .git 폴더를 넘긴다. gitleaks는 --gitleaks-ignore-path와 별개로
        # "검사 대상 폴더/.gitleaksignore"를 항상 읽기 때문에, 작업 트리를 넘기면 PR이 넣은
        # .gitleaksignore(지문 목록)로 자기 키를 숨길 수 있다. .git 안에는 PR이 파일을 넣을 수 없다.
        os.path.join(os.path.abspath(repo_dir), ".git"),
    ]


def run_scan(repo_dir, base, head, tmpdir, budget, gitleaks="gitleaks"):
    if not (isinstance(base, str) and HEX40.match(base) and isinstance(head, str) and HEX40.match(head)):
        return _result("error", reason="input")
    if not os.path.isdir(repo_dir) or not os.path.isdir(tmpdir):
        return _result("error", reason="input")
    git_dir = os.path.join(repo_dir, ".git")
    if os.path.islink(git_dir) or not os.path.isdir(git_dir):
        return _result("error", reason="input")

    cleanup_stale_workdirs(tmpdir)
    timeout = budget.for_step(GITLEAKS_TIMEOUT_CAP_S)
    if timeout < 1:
        return _result("error", reason="timeout")

    # gitleaks 작업 폴더 (권한 700, 비어 있음). 보고서는 여기에도 쓰지 않는다.
    workdir = tempfile.mkdtemp(prefix=WORKDIR_PREFIX, dir=tmpdir)

    env = {k: v for k, v in os.environ.items() if not k.startswith("GITLEAKS_")}
    try:
        try:
            proc = subprocess.Popen(
                build_command(gitleaks, repo_dir, base, head),
                cwd=workdir,
                env=env,
                stdin=subprocess.DEVNULL,
                stdout=subprocess.PIPE,
                stderr=subprocess.DEVNULL,
            )
        except OSError:
            return _result("error", reason="exec")
        try:
            out, _ = proc.communicate(timeout=timeout)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.communicate()
            return _result("error", reason="timeout")

        if proc.returncode == 0:
            return _result("clean")
        if proc.returncode != 2:
            return _result("error", reason="exec")
        if len(out) > MAX_REPORT_BYTES:
            return _result("error", reason="report")
        try:
            findings = sanitize(json.loads(out.decode("utf-8")))
        except (ValueError, ReportError):
            return _result("error", reason="report")
        finally:
            out = None
        if not findings:
            # 종료 코드 2인데 탐지가 0건이면 정상 상태가 아니다.
            return _result("error", reason="report")
        return _result("found", findings)
    finally:
        shutil.rmtree(workdir, ignore_errors=True)
