import os
import sys
import tempfile
from pathlib import Path

# one throwaway database for the whole test session, set before securevault.core is imported
os.environ["SECUREVAULT_DB"] = os.path.join(tempfile.mkdtemp(), "test_vault.db")
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
