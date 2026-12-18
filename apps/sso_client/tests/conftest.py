"""让 pytest 命令行入口也能导入项目根目录下的命名空间包。"""

import sys
from pathlib import Path

ROOT = str(Path(__file__).resolve().parents[3])
if ROOT not in sys.path:
    sys.path.insert(0, ROOT)
