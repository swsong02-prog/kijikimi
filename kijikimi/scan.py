"""① gitleaks 실행 → sanitize → raw 보고서 삭제를 한 프로세스에서 끝낸다.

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


def _result(status, findings=None, reason=None):
    return {"status": status, "findings": findings or [], "reason": reason}


def _remove(path):
    try:
        os.remove(path)
    except FileNotFoundError:
        pass


def cleanup_stale_workdirs(tmpdir, now=None):
    """다른 실행이 쓰고 있을 수 있으므로 STALE_AFTER_S보다 오래된 폴더만 지운다."""
    now = time.time() if now is None else now
    for p in glob.glob(os.path.join(tmpdir, WORKDIR_PREFIX + "*")):
        try:
            if os.path.isdir(p) and now - os.path.getmtime(p) > STALE_AFTER_S:
                shutil.rmtree(p, ignore_errors=True)
        except OSError:
            pass


def build_command(gitleaks, repo_dir, base, head, report_path):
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
        "--report-path", report_path,
        # 머지 커밋도 검사한다. remerge: 자동 머지 결과와 실제 머지 결과의 차이(=충돌 해결 때 손으로 넣은 내용)만 본다.
        # first-parent는 기본 브랜치에서 따라 들어온 예전 키까지 이번 PR 탓으로 돌리므로 쓰지 않는다 (git 2.36 이상 필요).
        f"--log-opts=--diff-merges=remerge {base}..{head}",
        os.path.abspath(repo_dir),
    ]


def run_scan(repo_dir, base, head, tmpdir, budget, gitleaks="gitleaks"):
    if not (isinstance(base, str) and HEX40.match(base) and isinstance(head, str) and HEX40.match(head)):
        return _result("error", reason="input")
    if not os.path.isdir(repo_dir) or not os.path.isdir(tmpdir):
        return _result("error", reason="input")

    cleanup_stale_workdirs(tmpdir)
    timeout = budget.for_step(GITLEAKS_TIMEOUT_CAP_S)
    if timeout < 1:
        return _result("error", reason="timeout")

    # 이 실행만 쓰는 폴더 (권한 700). 보고서 이름이 다른 실행과 겹치지 않는다.
    workdir = tempfile.mkdtemp(prefix=WORKDIR_PREFIX, dir=tmpdir)
    report_path = os.path.join(workdir, "report.json")

    env = {k: v for k, v in os.environ.items() if not k.startswith("GITLEAKS_")}
    try:
        try:
            proc = subprocess.run(
                build_command(gitleaks, repo_dir, base, head, report_path),
                cwd=workdir,
                env=env,
                stdin=subprocess.DEVNULL,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                timeout=timeout,
            )
        except subprocess.TimeoutExpired:
            return _result("error", reason="timeout")
        except OSError:
            return _result("error", reason="exec")

        if proc.returncode == 0:
            return _result("clean")
        if proc.returncode != 2:
            return _result("error", reason="exec")
        try:
            with open(report_path, "r", encoding="utf-8") as fh:
                report = json.load(fh)
            findings = sanitize(report)
        except (OSError, ValueError, ReportError):
            return _result("error", reason="report")
        if not findings:
            # 종료 코드 2인데 탐지가 0건이면 정상 상태가 아니다.
            return _result("error", reason="report")
        return _result("found", findings)
    finally:
        _remove(report_path)
        shutil.rmtree(workdir, ignore_errors=True)
