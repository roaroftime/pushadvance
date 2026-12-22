"""The graph handed to the structurer has a deterministic node and edge order.

networkx graphs iterate in insertion order, so without this the pseudocode of
a plain diamond came out as ``if/else`` or as ``if { ...; goto L; } ... L:``
depending on which blocks earlier passes happened to replace last.
"""
import itertools

import networkx
from ailment import Block
from angr.analyses.decompiler.decompiler import canonicalize_graph_order


def _diamond(order):
    """entry -> (a, b) -> exit, with nodes and edges inserted in the given order."""
    blocks = {name: Block(addr, 1, statements=[]) for name, addr in
              (("entry", 0x1000), ("a", 0x2000), ("b", 0x3000), ("exit", 0x4000))}
    edges = [("entry", "a"), ("entry", "b"), ("a", "exit"), ("b", "exit")]
    g = networkx.DiGraph()
    for i in order:
        src, dst = edges[i]
        g.add_edge(blocks[src], blocks[dst], kind=src + "->" + dst)
    return g, blocks


def _shape(g):
    return ([n.addr for n in g.nodes()],
            {n.addr: [s.addr for s in g.successors(n)] for n in g.nodes()},
            {n.addr: [p.addr for p in g.predecessors(n)] for n in g.nodes()})


def test_order_is_independent_of_insertion_order():
    shapes = set()
    for order in itertools.permutations(range(4)):
        g, _ = _diamond(order)
        out = canonicalize_graph_order(g)
        nodes, succs, preds = _shape(out)
        shapes.add((tuple(nodes), tuple(sorted((k, tuple(v)) for k, v in succs.items())),
                    tuple(sorted((k, tuple(v)) for k, v in preds.items()))))
        assert nodes == [0x1000, 0x2000, 0x3000, 0x4000]
        assert succs[0x1000] == [0x2000, 0x3000]
        assert preds[0x4000] == [0x2000, 0x3000]
    assert len(shapes) == 1


def test_graph_content_is_preserved():
    g, blocks = _diamond((3, 1, 0, 2))
    g.nodes[blocks["a"]]["mark"] = 7
    out = canonicalize_graph_order(g)
    assert set(out.nodes()) == set(g.nodes()) and set(out.edges()) == set(g.edges())
    assert all(out.nodes[n] is not None for n in out.nodes())
    assert out.nodes[blocks["a"]]["mark"] == 7
    assert out.get_edge_data(blocks["entry"], blocks["b"]) == {"kind": "entry->b"}
    # the very same block objects, not copies
    assert all(any(n is m for m in g.nodes()) for n in out.nodes())


def test_blocks_at_the_same_address_are_ordered_by_idx():
    b0, b1, b2 = Block(0x1000, 1, statements=[], idx=None), Block(0x1000, 1, statements=[], idx=2), \
        Block(0x1000, 1, statements=[], idx=1)
    g = networkx.DiGraph()
    g.add_edge(b0, b1)
    g.add_edge(b0, b2)
    out = canonicalize_graph_order(g)
    assert [n.idx for n in out.successors(b0)] == [1, 2]


def test_non_block_graph_is_left_alone():
    g = networkx.DiGraph()
    g.add_edge("x", "y")
    assert canonicalize_graph_order(g) is g


if __name__ == "__main__":
    import sys
    fns = [v for k, v in sorted(globals().items()) if k.startswith("test_") and callable(v)]
    failed = 0
    for fn in fns:
        try:
            fn()
            print("PASS " + fn.__name__)
        except AssertionError as e:
            failed += 1
            print("FAIL " + fn.__name__ + "  " + str(e)[:300])
    print(f"\n{len(fns) - failed} passed, {failed} failed")
    sys.exit(1 if failed else 0)
