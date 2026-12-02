import ast
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def check_source(name, source, allowed, modules):
    errors = []
    for node in ast.walk(ast.parse(source)):
        targets = []
        if isinstance(node, ast.Import):
            for alias in node.names:
                if alias.name == "aap":
                    errors.append(f"{name}:{node.lineno}: ambiguous package import")
                elif alias.name.startswith("aap."):
                    targets.append(alias.name.split(".")[1])
                elif alias.name.partition(".")[0] not in sys.stdlib_module_names:
                    errors.append(f"{name}:{node.lineno}: external import")
                elif alias.name.partition(".")[0] in {"importlib", "socket", "subprocess", "urllib", "http", "socketserver"} and not ((name in {"canonical", "cli", "optional_interfaces"} and alias.name == "subprocess") or (name == "optional_interfaces" and alias.name == "socketserver")):
                    errors.append(f"{name}:{node.lineno}: prohibited runtime import")
        elif isinstance(node, ast.ImportFrom):
            if node.level == 1:
                if node.module:
                    targets.append(node.module.split(".")[0])
                else:
                    targets.extend(alias.name for alias in node.names)
            elif node.level > 1:
                errors.append(f"{name}:{node.lineno}: relative import escapes package")
            elif node.module == "aap":
                targets.extend(alias.name for alias in node.names)
            elif node.module and node.module.startswith("aap."):
                targets.append(node.module.split(".")[1])
            elif node.module and node.module.partition(".")[0] not in sys.stdlib_module_names:
                errors.append(f"{name}:{node.lineno}: external import")
            elif node.module and node.module.partition(".")[0] in {"importlib", "socket", "subprocess", "urllib", "http", "socketserver"} and not ((name in {"canonical", "cli", "optional_interfaces"} and node.module == "subprocess") or (name == "optional_interfaces" and node.module == "socketserver")):
                errors.append(f"{name}:{node.lineno}: prohibited runtime import")
        elif isinstance(node, ast.Call):
            called = node.func
            if (isinstance(called, ast.Name) and called.id in {"eval", "exec", "__import__"}
                    or isinstance(called, ast.Attribute) and called.attr in {"import_module", "__import__"}):
                errors.append(f"{name}:{node.lineno}: dynamic execution/import")
        for target in targets:
            if target not in modules or target not in allowed:
                errors.append(f"{name}:{node.lineno}: disallowed module dependency {target}")
    return errors


def main():
    spec = json.loads((ROOT / "spec/aap04/architecture.json").read_text(encoding="utf-8"))
    modules = {module["id"]: module["name"] for module in spec["modules"]}
    allowed = {module["name"]: {modules[key] for key in module["depends_on"]} for module in spec["modules"]}
    allowed["__init__"] = set()
    allowed["__main__"] = {"cli"}
    paths = {path.stem: path for path in (ROOT / "aap").glob("*.py")}
    errors = []
    if set(paths) != set(allowed):
        errors.append("package module inventory does not match architecture")
    if any(path.is_dir() and path.name != "__pycache__" for path in (ROOT / "aap").iterdir()):
        errors.append("nested package directories require explicit architecture review")
    for name, path in paths.items():
        errors.extend(check_source(name, path.read_text(encoding="utf-8"), allowed.get(name, set()), set(allowed)))
    if errors:
        print("\n".join(errors), file=sys.stderr)
        return 1
    print("Architecture module inventory and static import boundaries verified.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
