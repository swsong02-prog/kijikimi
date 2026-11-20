"""테스트 공용 도구. 합성 키는 실행할 때마다 무작위로 만든다 (저장소에 키 모양 문자열을 두지 않음)."""
import os
import random
import string
import subprocess
import time

from kijikimi.budget import Budget

B32 = string.ascii_uppercase + "234567"


def synthetic_aws_key():
    rnd = random.SystemRandom()
    return "AKIA" + "".join(rnd.choice(B32) for _ in range(16))


def sha(c):
    return (c * 40)[:40]


def fresh_budget(total=45.0):
    return Budget(time.time(), total=total)


def git(repo, *args):
    env = dict(os.environ, GIT_AUTHOR_NAME="t", GIT_AUTHOR_EMAIL="t@example.invalid",
               GIT_COMMITTER_NAME="t", GIT_COMMITTER_EMAIL="t@example.invalid")
    out = subprocess.run(["git", "-C", repo, *args], env=env, check=True,
                         stdout=subprocess.PIPE, stderr=subprocess.DEVNULL)
    return out.stdout.decode().strip()


def commit_file(repo, path, content, msg="c"):
    full = os.path.join(repo, path)
    os.makedirs(os.path.dirname(full) or repo, exist_ok=True)
    with open(full, "w", encoding="utf-8") as fh:
        fh.write(content)
    git(repo, "add", "-A")
    git(repo, "commit", "-q", "-m", msg)
    return git(repo, "rev-parse", "HEAD")


def init_repo(path):
    os.makedirs(path, exist_ok=True)
    git(path, "init", "-q", "-b", "main")
    return commit_file(path, "README.md", "hello\n", "init")


def filler(n):
    return "".join(f"line{i}\n" for i in range(1, n + 1))
