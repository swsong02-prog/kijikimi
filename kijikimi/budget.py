"""잡 시간 예산. 모든 외부 작업의 시간 상한을 여기서 계산한다."""
import os
import threading
import time

COMMENT_RESERVE_S = 8.0


def env_cap(name, default, low=1.0, high=600.0):
    """단계별 시간 상한을 환경변수로 조정한다 (GitHub 제공 러너처럼 느린 환경용).
    값이 없거나 숫자가 아니거나 범위 밖이면 기본값을 쓴다."""
    raw = os.environ.get(name)
    if raw is None or raw.strip() == "":
        return float(default)
    try:
        v = float(raw)
    except ValueError:
        return float(default)
    if not (low <= v <= high):
        return float(default)
    return v


class Budget:
    def __init__(self, start, total=45.0, reserve=COMMENT_RESERVE_S, clock=time.time):
        self.start = float(start)
        self.total = float(total)
        self.reserve = float(reserve)
        self.clock = clock

    def elapsed(self):
        return self.clock() - self.start

    def remaining(self):
        return self.total - self.elapsed()

    def for_step(self, cap):
        """댓글용 예약 시간을 남기고 쓸 수 있는 시간 (0 이상)."""
        return max(0.0, min(float(cap), self.remaining() - self.reserve))

    def for_api(self, cap=5.0):
        """GitHub API 한 번에 줄 시간. 예산을 넘겼어도 1초는 준다(댓글은 늦게라도 남긴다)."""
        return max(1.0, min(float(cap), self.remaining()))

    def for_lookup(self, cap=5.0, write_reserve=6.0):
        """조회용 API 시간. 쓰기(5초)와 쓰기 직전 HEAD 재확인(1초) 몫을 남긴다. 그래도 최소 1초는 준다.

        P1(45초)은 목표치다(PLAN 15.2): 예산을 넘겨도 댓글은 1회 시도하고 run.py가 "P1 초과"를 로그로 남긴다.
        """
        return max(1.0, min(float(cap), self.remaining() - write_reserve))

    def over(self):
        return self.remaining() < 0


class DeadlineExceeded(TimeoutError):
    pass


def call_with_deadline(fn, args, deadline_s):
    """fn(*args)를 별도 스레드에서 실행하고 deadline_s가 지나면 기다리지 않고 포기한다.

    소켓 timeout은 '한 번 읽을 때'의 대기 제한이라, 서버가 조금씩 보내면 전체 시간이 제한을 넘는다.
    그래서 전체 경과 시간은 join(timeout)으로 끊는다. 남은 스레드는 daemon이라 프로세스 종료 때 함께 끝난다.
    """
    box = {}

    def target():
        try:
            box["ok"] = fn(*args)
        except BaseException as e:  # noqa: BLE001
            box["err"] = e

    t = threading.Thread(target=target, daemon=True)
    t.start()
    t.join(deadline_s)
    if t.is_alive():
        raise DeadlineExceeded("deadline")
    if "err" in box:
        raise box["err"]
    return box.get("ok")
