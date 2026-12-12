"""Group link parsing, cycle detection, recursive expansion, validation, and SOPS storage."""

from __future__ import annotations

from .common import die


def parse_link_value(raw: str) -> list[str]:
    """Parse a comma-separated `_sec_links` entry into deduplicated ordered targets."""
    return list(dict.fromkeys(tok.strip() for tok in raw.split(",") if tok.strip()))


def format_link_value(targets: list[str]) -> str:
    """Serialize ordered link targets into the comma-separated `_sec_links` format."""
    return ",".join(dict.fromkeys(tok for tok in targets if tok))


def find_link_cycle(links: dict[str, list[str]]) -> list[str] | None:
    """Return a closed cycle of group names if `_sec_links` contains any cycle, else None."""
    state: dict[str, int] = {}
    stack: list[str] = []

    def dfs(node: str) -> list[str] | None:
        state[node] = 1
        stack.append(node)
        seen_nbrs: set[str] = set()
        for tok in links.get(node, ()):
            nbr = tok.split(".", 1)[0]
            if nbr in seen_nbrs:
                continue
            seen_nbrs.add(nbr)
            st = state.get(nbr, 0)
            if st == 1:
                idx = stack.index(nbr)
                return [*stack[idx:], nbr]
            if st == 0 and nbr in links:
                cyc = dfs(nbr)
                if cyc is not None:
                    return cyc
        stack.pop()
        state[node] = 2
        return None

    for grp in links:
        if state.get(grp, 0) == 0:
            cyc = dfs(grp)
            if cyc is not None:
                return cyc
    return None


def expand_group_targets(
    group: str,
    groups: dict[str, dict[str, str]],
    links: dict[str, list[str]],
    *,
    cache=None,
    paths=None,
    skip_invalid=False,
) -> dict[str, str]:
    """Memoize completed groups only within this immutable graph snapshot."""
    if cache is None:
        cache = {}
    stack = []

    def expand(name):
        if name in cache:
            return cache[name]
        if name in stack:
            cycle = " -> ".join(stack[stack.index(name):] + [name])
            die(f"cyclic group link detected: {cycle}")
        stack.append(name)
        resolved = {}
        for tok in links.get(name, ()):
            source, dot, key = tok.partition(".")
            sub = expand(source) if source in groups or source in links else None
            if sub is None or (dot and key not in sub):
                if skip_invalid:
                    continue
                die(f"dangling link target in group '{name}': {tok}")
            if paths is not None:
                for item in ([key] if dot else sub):
                    paths[name, item] = [name, *paths[source, item]]
            if dot:
                resolved[key] = sub[key]
            else:
                resolved.update(sub)
        direct = groups.get(name, {})
        resolved.update(direct)
        if paths is not None:
            for key in direct:
                paths[name, key] = [name]
        stack.pop()
        cache[name] = resolved
        return resolved

    return expand(group)


def _valid_target(tok, groups, links, cache):
    group, dot, key = tok.partition(".")
    if group not in groups and group not in links:
        return False
    return not dot or key in expand_group_targets(group, groups, links, cache=cache, skip_invalid=True)


def find_link_errors(
    groups: dict[str, dict[str, str]],
    links: dict[str, list[str]],
) -> list[str]:
    """Validate link graph acyclicity, non-empty rules, and target existence."""
    errors: list[str] = []
    cycle = find_link_cycle(links)
    if cycle is not None:
        return [f"cyclic group link detected: {' -> '.join(cycle)}"]

    cache = {}
    for src_grp, targets in links.items():
        if not targets:
            errors.append(f"empty link definition for group '{src_grp}'")
            continue
        for tok in targets:
            if not _valid_target(tok, groups, links, cache):
                errors.append(f"dangling link target in group '{src_grp}': {tok}")

    return errors


def prune_dangling_links(
    removed_keys: list[tuple[str, str]],
    groups: dict[str, dict[str, str]],
    links: dict[str, list[str]],
) -> dict[str, list[str]]:
    """Calculate remaining links without modifying the store."""
    if not links:
        return {}

    remaining_groups = groups.copy()
    for group, key in removed_keys:
        if remaining_groups[group] is groups[group]:
            remaining_groups[group] = groups[group].copy()
        del remaining_groups[group][key]
        if not remaining_groups[group]:
            del remaining_groups[group]

    remaining_links = links.copy()
    changed = True
    while changed:
        changed = False
        cache = {}
        for src_grp in list(remaining_links):
            kept = [tok for tok in remaining_links[src_grp]
                    if _valid_target(tok, remaining_groups, remaining_links, cache)]
            if kept != remaining_links[src_grp]:
                changed = True
                if kept:
                    remaining_links[src_grp] = kept
                else:
                    del remaining_links[src_grp]

    return remaining_links
