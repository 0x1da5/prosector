import sys
from pathlib import Path

# the repo-wide pytest run uses importlib import mode, so make `elfbuild` importable explicitly
sys.path.insert(0, str(Path(__file__).parent))
