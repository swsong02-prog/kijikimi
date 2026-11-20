"""잡 시간 예산. 모든 외부 작업의 시간 상한을 여기서 계산한다."""
import time

COMMENT_RESERVE_S = 8.0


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
