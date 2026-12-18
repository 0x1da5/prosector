import sys
from pathlib import Path

# the repo-wide pytest run uses importlib import mode, so make `elfbuild` importable explicitly; the PE tests build
# their files with format-inspector's `pegen`, reached the same way (after this folder, so local names come first)
sys.path.insert(0, str(Path(__file__).parent))
sys.path.append(str(Path(__file__).parents[2] / "format-inspector" / "tests"))
