import sys
from pathlib import Path

# the test ELFs come from the disassembler's own builder (struct around hand-assembled bytes; nothing committed)
sys.path.insert(0, str(Path(__file__).parents[1] / "tools" / "disassembler" / "tests"))
sys.path.insert(0, str(Path(__file__).parents[1] / "tools" / "format-inspector" / "tests"))  # pegen: test PEs
sys.path.insert(0, str(Path(__file__).parent))
