from pathlib import Path
from aap.sdk import inspect

result = inspect(Path("spec/aap03/examples/evidence-incomplete.json"))
print(result.to_text())
raise SystemExit(result.exit_code)
