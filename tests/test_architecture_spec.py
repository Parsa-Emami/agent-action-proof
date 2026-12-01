import json
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def load(path):
    return json.loads((ROOT / path).read_text(encoding="utf-8"))


class ArchitectureSpecTests(unittest.TestCase):
    def setUp(self):
        self.model = load("spec/aap04/architecture.json")
        self.risks = load("spec/aap04/threat-register.json")["risks"]
        self.requirements = {r["id"] for r in load("spec/aap03/requirements.json")["requirements"]}
        self.criteria = {a["id"] for a in load("spec/aap03/acceptance.json")["criteria"]}

    def test_module_traceability_and_dag(self):
        modules = self.model["modules"]
        graph = {m["id"]: set(m["depends_on"]) for m in modules}
        self.assertEqual(len(graph), len(modules))
        self.assertEqual(set().union(*(set(m["requirements"]) for m in modules)), self.requirements)
        self.assertTrue(all(deps <= graph.keys() for deps in graph.values()))
        visited = set()
        active = set()

        def visit(node):
            self.assertNotIn(node, active)
            if node in visited:
                return
            active.add(node)
            for dependency in graph[node]:
                visit(dependency)
            active.remove(node)
            visited.add(node)

        for node in graph:
            visit(node)

    def test_offline_verification_cannot_depend_on_dispatch(self):
        graph = {m["id"]: set(m["depends_on"]) for m in self.model["modules"]}
        reachable = set()
        pending = ["M09"]
        while pending:
            node = pending.pop()
            if node not in reachable:
                reachable.add(node)
                pending.extend(graph[node])
        self.assertTrue({"M07", "M10", "M11", "M13"}.isdisjoint(reachable))

    def test_all_boundaries_and_stride_categories_covered(self):
        boundaries = {b["id"] for b in self.model["boundaries"]}
        self.assertEqual(len(boundaries), 10)
        self.assertEqual({r["boundary"] for r in self.risks}, boundaries)
        self.assertEqual({r["stride"] for r in self.risks}, set("STRIDE"))
        self.assertEqual(len({r["id"] for r in self.risks}), 30)
        for risk in self.risks:
            self.assertIn(risk["acceptance_id"], self.criteria)
            self.assertTrue(risk["mitigation"])
            self.assertEqual(risk["status"], "open")
            self.assertEqual(risk["residual_risk"], "unassessed")

    def test_acceptance_gates_cover_all_criteria(self):
        gates = self.model["gates"]
        self.assertEqual(len({g["id"] for g in gates}), 13)
        self.assertEqual(set().union(*(set(g["acceptance_ids"]) for g in gates)), self.criteria)
        self.assertTrue(all(g["state"] == "planned" for g in gates))

    def test_adr_status_and_review_not_fabricated(self):
        files = sorted((ROOT / "docs/adr").glob("00[01][0-9]-*.md"))
        proposed = [p for p in files if 2 <= int(p.name[:4]) <= 11]
        self.assertEqual(len(proposed), 10)
        self.assertTrue(all("Status: Proposed" in p.read_text(encoding="utf-8") for p in proposed))
        self.assertEqual(self.model["state"], "proposed_pending_review")
