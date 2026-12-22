"""키지킴이 로컬 검사 진입점: python kj_local.py [저장소] [--ai]"""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from kijikimi import local  # noqa: E402

if __name__ == "__main__":
    sys.exit(local.main())
