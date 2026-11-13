from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from threading import Barrier

from ai.tools.code_tools import current_code_tools, use_code_tools
from scripts.python_code_tools_backend import create_python_code_tools


def test_simultaneous_scans_keep_repositories_separate(tmp_path):
    roots = [tmp_path / "first", tmp_path / "second"]
    for root, marker in zip(roots, ("FIRST_ONLY", "SECOND_ONLY")):
        root.mkdir()
        (root / "app.py").write_text(f"def same_name():\n    return '{marker}'\n", encoding="utf-8")
    tools = [create_python_code_tools(root)[0] for root in roots]
    barrier = Barrier(2)

    def run(index):
        with use_code_tools(tools[index]):
            barrier.wait(timeout=5)
            return current_code_tools().get_function_body("same_name").data

    with ThreadPoolExecutor(max_workers=2) as executor:
        first, second = list(executor.map(run, range(2)))
    assert "FIRST_ONLY" in first and "SECOND_ONLY" not in first
    assert "SECOND_ONLY" in second and "FIRST_ONLY" not in second


def test_backend_rejects_absolute_and_parent_paths_outside_root(tmp_path):
    root = tmp_path / "target"
    root.mkdir()
    (root / "inside.py").write_text("x = 1\n", encoding="utf-8")
    outside = tmp_path / "private.py"
    outside.write_text("SECRET_MARKER = 1\n", encoding="utf-8")
    tools, _ = create_python_code_tools(root)
    assert tools.get_dataflow_path("inside.py", 1).success
    for path in (str(outside), "../private.py"):
        result = tools.get_dataflow_path(path, 1)
        assert not result.success
        assert "SECRET_MARKER" not in str(result.model_dump())


def test_scoped_tools_reach_langgraph_worker(tmp_path):
    from langgraph.graph import END, StateGraph
    from typing import TypedDict

    class State(TypedDict):
        body: str

    (tmp_path / "source.py").write_text("def sample():\n    return 'SCOPED'\n", encoding="utf-8")
    tools, _ = create_python_code_tools(tmp_path)
    graph = StateGraph(State)
    graph.add_node("read", lambda state: {
        "body": current_code_tools().get_function_body("sample").data,
    })
    graph.set_entry_point("read")
    graph.add_edge("read", END)
    with use_code_tools(tools):
        result = graph.compile().invoke({"body": ""})
    assert "SCOPED" in result["body"]
