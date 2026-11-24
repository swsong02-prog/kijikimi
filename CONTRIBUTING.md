# 기여 안내

## 개발 환경

- Python 3.12 (표준 라이브러리만 씁니다 — 설치할 패키지가 없습니다)
- git 2.36 이상
- gitleaks 8.30 (`~/bin/gitleaks` 또는 `PATH`, 또는 `KIJIKIMI_GITLEAKS`로 경로 지정)

```bash
python3 -m unittest discover -s tests -t .
```

gitleaks가 없으면 통합 테스트는 건너뜁니다. CI는 건너뛴 테스트가 있으면 실패합니다.

## 규칙

- **진짜 키를 커밋하지 마세요.** 테스트 키는 `tests/helpers.py`의 `synthetic_aws_key()`처럼
  실행할 때 무작위로 만듭니다.
- 로그·댓글에는 상태·건수·시간만 남깁니다. 파일 경로, 키, 토큰, 예외 메시지를 출력하지 마세요.
- 보호 장치를 바꾸면 그 장치를 깨뜨리려는 테스트를 같이 추가해 주세요.
- 탐지 규칙을 추가하면 `kijikimi/rules.py`에 한국어 라벨과 고정 설명 문장을 함께 넣어 주세요.

## PR

PR을 열면 GitHub Actions에서 테스트가 자동으로 돕니다. 보안 문제는 PR 대신
[SECURITY.md](SECURITY.md)의 방법으로 알려 주세요.
