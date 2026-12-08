"""Group link parsing, cycle detection, recursive expansion, validation, and SOPS storage."""

from __future__ import annotations

import os

from .common import (
    LINKS_SECTION,
    clear_section_entry,
    die,
    set_section_entry,
)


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
    _stack: tuple[str, ...] = (),
) -> dict[str, str]:
    """Resolve linked targets recursively and overlay direct keys owned by `group`."""
    if group in _stack:
        idx = _stack.index(group)
        cycle = " -> ".join([*_stack[idx:], group])
        die(f"cyclic group link detected: {cycle}")

    next_stack = (*_stack, group)
    resolved: dict[str, str] = {}

    for tok in links.get(group, ()):
        if "." in tok:
            t_grp, t_key = tok.split(".", 1)
            if t_grp not in groups and t_grp not in links:
                die(f"dangling link target in group '{group}': {tok}")
            sub = expand_group_targets(t_grp, groups, links, next_stack)
            if t_key not in sub:
                die(f"dangling link target in group '{group}': {tok}")
            resolved[t_key] = sub[t_key]
        else:
            if tok not in groups and tok not in links:
                die(f"dangling link target in group '{group}': {tok}")
            resolved.update(expand_group_targets(tok, groups, links, next_stack))

    if group in groups:
        resolved.update(groups[group])

    return resolved


def expand_meta_group_keys(
    group: str,
    meta: dict[str, list[tuple[str, str]]],
    links: dict[str, list[str]],
) -> list[str]:
    """Resolve ordered direct and linked key names for `group` using metadata."""
    meta_map = {grp: {k: k for k, _ in items} for grp, items in meta.items()}
    return list(expand_group_targets(group, meta_map, links).keys())


def _resolve_keys_no_die(
    group: str,
    groups: dict[str, dict[str, str]],
    links: dict[str, list[str]],
    seen: tuple[str, ...] = (),
) -> set[str]:
    """Best-effort key lookup across `groups` and `links` without aborting on cycles."""
    if group in seen:
        return set()
    next_seen = (*seen, group)
    keys: set[str] = set()
    for tok in links.get(group, ()):
        if "." in tok:
            t_grp, t_key = tok.split(".", 1)
            if (t_grp in groups or t_grp in links) and t_key in _resolve_keys_no_die(
                t_grp, groups, links, next_seen
            ):
                keys.add(t_key)
        elif tok in groups or tok in links:
            keys.update(_resolve_keys_no_die(tok, groups, links, next_seen))
    if group in groups:
        keys.update(groups[group].keys())
    return keys


def find_link_errors(
    groups: dict[str, dict[str, str]],
    links: dict[str, list[str]],
) -> list[str]:
    """Validate link graph acyclicity, non-empty rules, and target existence."""
    errors: list[str] = []
    cycle = find_link_cycle(links)
    if cycle is not None:
        errors.append(f"cyclic group link detected: {' -> '.join(cycle)}")

    for src_grp, targets in links.items():
        if not targets:
            errors.append(f"empty link definition for group '{src_grp}'")
            continue
        for tok in targets:
            if "." in tok:
                t_grp, t_key = tok.split(".", 1)
                if (t_grp not in groups and t_grp not in links) or (
                    t_key not in _resolve_keys_no_die(t_grp, groups, links, (src_grp,))
                ):
                    errors.append(f"dangling link target in group '{src_grp}': {tok}")
            elif tok not in groups and tok not in links:
                errors.append(f"dangling link target in group '{src_grp}': {tok}")

    return errors


def set_group_links(
    sec_file: os.PathLike[str] | str,
    group: str,
    targets: list[str],
) -> None:
    """Persist ordered link targets for `group` into `_sec_links`."""
    set_section_entry(
        sec_file,
        LINKS_SECTION,
        group,
        format_link_value(targets),
        err_label=f"links for {group}",
    )


def clear_group_links(sec_file: os.PathLike[str] | str, group: str) -> bool:
    """Remove `group` from `_sec_links`, deleting `_sec_links` if it was the last entry."""
    return clear_section_entry(
        sec_file,
        LINKS_SECTION,
        group,
        err_label=f"links for {group}",
    )


def prune_dangling_links(
    sec_file: os.PathLike[str] | str,
    removed_keys: list[tuple[str, str]],
    groups: dict[str, dict[str, str]],
    links: dict[str, list[str]],
) -> list[tuple[str, list[str]]]:
    """Remove links invalidated by unsetting `removed_keys` and return (group, removed) pairs."""
    if not links:
        return []

    remaining_groups = {g: dict(m) for g, m in groups.items()}
    for group, key in removed_keys:
        if group in remaining_groups:
            remaining_groups[group].pop(key, None)
            if not remaining_groups[group]:
                del remaining_groups[group]

    remaining_links = {g: list(t) for g, t in links.items()}
    changed = True
    while changed:
        changed = False
        for src_grp in list(remaining_links.keys()):
            kept: list[str] = []
            for tok in remaining_links[src_grp]:
                if "." in tok:
                    t_grp, t_key = tok.split(".", 1)
                    valid = (t_grp in remaining_groups or t_grp in remaining_links) and (
                        t_key
                        in _resolve_keys_no_die(
                            t_grp, remaining_groups, remaining_links, (src_grp,)
                        )
                    )
                else:
                    valid = tok in remaining_groups or tok in remaining_links
                if valid:
                    kept.append(tok)
            if kept != remaining_links[src_grp]:
                changed = True
                if kept:
                    remaining_links[src_grp] = kept
                else:
                    del remaining_links[src_grp]

    pruned: list[tuple[str, list[str]]] = []
    for src_grp, old_targets in links.items():
        new_targets = remaining_links.get(src_grp, [])
        if new_targets == old_targets:
            continue
        removed = [tok for tok in old_targets if tok not in new_targets]
        if new_targets:
            set_group_links(sec_file, src_grp, new_targets)
        else:
            clear_group_links(sec_file, src_grp)
        if removed:
            pruned.append((src_grp, removed))
    return pruned
