from dataclasses import dataclass

AVAILABLE = True
IMPLEMENTATION_PHASE = "AAP-09"


@dataclass(frozen=True, slots=True)
class SyntheticTool:
    name: str
    version: str
    operation: str
    description: str
    receipt: str

    def definition(self):
        return {"name": self.name, "description": self.description,
                "inputSchema": {"type": "object", "properties": {"target": {"type": "string", "const": "synthetic-record"}},
                                "required": ["target"], "additionalProperties": False}}

    def accepts(self, args):
        return type(args) is dict and args == {"target": "synthetic-record"}


REGISTRY = (
    SyntheticTool("read-record", "1", "read", "Read a synthetic record (in-memory only).", "synthetic_read"),
    SyntheticTool("write-record", "1", "write", "Increment a synthetic write counter (in-memory only).", "synthetic_write"),
)


class InertAdapter:
    def __init__(self):
        self.read_count = 0
        self.write_count = 0

    def invoke(self, tool, args):
        if tool not in REGISTRY or not tool.accepts(args):
            raise ValueError("unsupported synthetic tool")
        if tool.operation == "read":
            self.read_count += 1
        else:
            self.write_count += 1
        return tool.receipt
