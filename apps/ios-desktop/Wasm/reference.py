"""Print the expected O document outputs as a JSON map, using only Python's
standard library. The oracles do not parse the programs or run JavaScript.
"""

import json
from math import dist, sqrt


def routes():
    # Enumerate every simple path independently of the demo's Dijkstra runs.
    links = {
        "AB": 4, "AC": 2, "BC": 1, "BD": 2, "BE": 9, "CD": 7, "CE": 6,
        "DE": 2, "DF": 3, "EF": 2, "EG": 7, "FG": 2, "DG": 10,
    }

    def paths(path="A", ms=0, used=frozenset()):
        if path[-1] == "G":
            yield ms, path, used
            return
        for edge, delay in links.items():
            if path[-1] in edge:
                nxt = edge.replace(path[-1], "")
                if nxt not in path:
                    yield from paths(path + nxt, ms + delay, used | {edge})

    candidates = list(paths())
    normal, baseline, _ = min(candidates)
    outages = {
        edge: min((cost, path) for cost, path, used in candidates if edge not in used)
        for edge in links
    }
    worst = max(outages, key=lambda key: outages[key][0])
    delay, detour = outages[worst]
    assert all(ms >= normal for ms, _ in outages.values())
    assert sum(ms == delay for ms, _ in outages.values()) == 1
    return (
        f"Mesh routing\nNormal      {' > '.join(baseline)}  {normal} ms\n"
        f"Worst loss  {worst[0]}-{worst[1]} offline (+{delay-normal} ms)\n"
        f"Rerouted    {' > '.join(detour)}  {delay} ms\n"
        f"Single-link failures checked  {len(outages)}"
    )


def geometry():
    # Eight corners of a box. The mutually orthogonal half-edges are the
    # principal directions and their squared lengths are the variances.
    center = (4, -2, 7)
    edges = [(8, 4, 8), (2, 4, -4), (-2, 2, 1)]
    for i, v in enumerate(edges):
        for w in edges[:i]:
            assert sum(x * y for x, y in zip(v, w)) == 0
    lengths = [dist(edge, (0, 0, 0)) for edge in edges]
    longest = max(lengths)
    axis = edges[lengths.index(longest)]
    direction = ", ".join(f"{x / longest:.4f}" for x in axis)
    total = sum(x*x for x in lengths)
    retained = 100 * longest**2 / total
    rms = sqrt(total - longest**2)
    return (
        f"3D Gaussian fit\nCentroid  {', '.join(map(str, center))}\n"
        f"Major axis  {direction}\nVariance retained  {retained:.2f}%\n"
        f"RMS distance to axis  {rms:.4f}"
    )


if __name__ == "__main__":
    print(json.dumps({"Routes.O": routes(), "Geometry.O": geometry()}, indent=2))
