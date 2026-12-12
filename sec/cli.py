"""CLI argument parsing and fast-path dispatch."""

from __future__ import annotations

import sys


def _lazy(module_name: str, func_name: str):
    import importlib

    def handler(args) -> int:
        mod = importlib.import_module(f".{module_name}", __package__)
        return getattr(mod, func_name)(args)

    return handler


def build_parser():
    import argparse

    from .common import VERSION, default_shim_bin_dir

    parser = argparse.ArgumentParser(
        prog="sec",
        description="Manage encrypted sops/age environment variables and inject them per command.",
    )
    parser.add_argument(
        "-V",
        "--version",
        action="version",
        version=f"%(prog)s {VERSION}",
    )
    sub = parser.add_subparsers(dest="subcommand", required=True)

    p_deps = sub.add_parser("deps", help="Show dependency paths or install missing tools without sudo")
    p_deps.add_argument("action", nargs="?", choices=["install"], help="Download missing tools for this user")
    p_deps.add_argument("tool", nargs="?", choices=["sops", "age-keygen"], help="Install only this tool")
    p_deps.set_defaults(func=_lazy("deps", "cmd_deps"))

    p_init = sub.add_parser("init", help="Initialize age keypair, .sops.yaml, and encrypted secrets file")
    p_init.add_argument("--force", action="store_true", help="Overwrite .sops.yaml and secrets file (keeps existing age key)")
    p_init.set_defaults(func=_lazy("store", "cmd_init"))

    p_ls = sub.add_parser("ls", aliases=["list"], help="List groups, keys, and comments (never prints values)")
    p_ls.add_argument("group", nargs="?", help="Optional group filter")
    p_ls.add_argument("--json", action="store_true", help="Output JSON")
    p_ls.add_argument("--no-decrypt", action="store_true", help="Read encrypted file only without decrypting comments")
    expiry_filter = p_ls.add_mutually_exclusive_group()
    expiry_filter.add_argument("--expired", action="store_true", help="Only list expired keys")
    expiry_filter.add_argument("--expires-within", metavar="DURATION", help="Only list active keys expiring within e.g. 7d")
    p_ls.set_defaults(func=_lazy("store", "cmd_ls"))

    p_explain = sub.add_parser("explain", help="Show selected keys, source groups, link paths and status, never values")
    p_explain.add_argument("targets", help="Comma-separated groups, keys, group.KEY, or 'all'")
    p_explain.add_argument("--json", action="store_true", help="Output JSON")
    p_explain.set_defaults(func=_lazy("store", "cmd_explain"))

    p_edit = sub.add_parser("edit", help="Edit encrypted secrets file with sops")
    p_edit.set_defaults(func=_lazy("store", "cmd_edit"))

    p_set = sub.add_parser("set", help="Set or rotate a single key in a group")
    p_set.add_argument("group", help="Group name (e.g. llm, ops, app)")
    p_set.add_argument("key", help="Environment variable name")
    p_set.add_argument(
        "-m",
        "--message",
        default=None,
        metavar="COMMENT",
        help="Set or update key comment shown by 'sec ls' (pass '' to clear)",
    )
    p_set.add_argument(
        "-e",
        "--expires",
        default=None,
        metavar="TIME",
        help="Expiration duration or timestamp (e.g. 12h, 7d, 2026-12-31, or 'never' to clear)",
    )
    p_set.set_defaults(func=_lazy("mutate", "cmd_set"))

    p_unset = sub.add_parser(
        "unset",
        aliases=["rm"],
        help="Remove a key from a group, or prune expired keys",
    )
    p_unset.add_argument(
        "group",
        nargs="?",
        help="Group name (optional with --expired; also accepts group.KEY)",
    )
    p_unset.add_argument(
        "key",
        nargs="?",
        help="Environment variable name (omit with --expired)",
    )
    p_unset.add_argument(
        "--expired",
        action="store_true",
        help="Remove all expired keys (optionally scoped to one group)",
    )
    p_unset.add_argument(
        "--dry-run",
        action="store_true",
        help="Preview expired keys that would be removed without modifying the store",
    )
    p_unset.add_argument(
        "-y",
        "--yes",
        action="store_true",
        help="Skip interactive confirmation when removing expired keys",
    )
    p_unset.set_defaults(func=_lazy("mutate", "cmd_unset"))

    p_get = sub.add_parser("get", help="Copy a secret to clipboard (-c) or print with --print on TTY")
    mode_grp = p_get.add_mutually_exclusive_group()
    mode_grp.add_argument("-c", "--clip", action="store_true", help="Copy secret to clipboard")
    mode_grp.add_argument("--print", action="store_true", help="Print secret to interactive TTY stdout")
    p_get.add_argument(
        "--ttl",
        type=int,
        default=0,
        metavar="SECONDS",
        help="Clear clipboard after N seconds if unchanged (with -c)",
    )
    p_get.add_argument("target", help="KEY or group.KEY")
    p_get.set_defaults(func=_lazy("clipboard", "cmd_get"))

    p_run = sub.add_parser("run", help="Run a command with selected secrets injected and stdout/stderr redacted")
    p_run.add_argument("--strict", action="store_true", help="Refuse an empty selection or any expired or empty key")
    p_run.add_argument("targets", help="Comma-separated groups, keys, group.KEY, or 'all'")
    p_run.add_argument("cmd", nargs=argparse.REMAINDER, help="Command to execute (after --)")
    p_run.set_defaults(func=_lazy("runner", "cmd_run"))

    p_exec = sub.add_parser("exec", help="Exec directly into a command with selected secrets injected")
    p_exec.add_argument("targets", help="Comma-separated groups, keys, group.KEY, or 'all'")
    p_exec.add_argument("cmd", nargs=argparse.REMAINDER, help="Command to execute (after --)")
    p_exec.set_defaults(func=_lazy("runner", "cmd_exec"))

    p_env = sub.add_parser(
        "env",
        help='Print shell export/unset statements for eval (used by .envrc or \'eval "$(sec env --export ...)"\')',
    )
    env_mode = p_env.add_mutually_exclusive_group()
    env_mode.add_argument(
        "--export",
        action="store_true",
        help='Print export lines to load into current shell via eval "$(sec env --export <targets>)"',
    )
    env_mode.add_argument(
        "--unset",
        action="store_true",
        help='Print unset lines to clear current shell via eval "$(sec env --unset [targets])"',
    )
    p_env.add_argument("targets", nargs="*", help="Comma-separated groups, keys, group.KEY, or 'all'")
    p_env.add_argument("--track", action="store_true", help=argparse.SUPPRESS)
    p_env.set_defaults(func=_lazy("runner", "cmd_env"))

    p_hook = sub.add_parser("hook", help="Print shell wrapper, completions, and optional tool functions")
    p_hook.add_argument("shell", choices=["zsh", "bash"], help="Target shell")
    p_hook.add_argument(
        "-w",
        "--wrap",
        action="append",
        default=[],
        metavar="TOOL:TARGETS",
        help="Generate a shell wrapper function for TOOL injecting TARGETS (repeatable)",
    )
    p_hook.set_defaults(func=_lazy("shell", "cmd_hook"))

    p_use = sub.add_parser("use", help="Export targets into current shell (requires 'eval \"$(sec hook <shell>)\"')")
    p_use.add_argument("targets", nargs="+", help="Groups, keys, group.KEY, or 'all'")
    p_use.set_defaults(func=_lazy("shell", "cmd_use"))

    p_clear = sub.add_parser("clear", help="Unset exported targets from current shell (requires shell hook)")
    p_clear.add_argument("targets", nargs="*", help="Optional groups/keys to unset (default: all)")
    p_clear.set_defaults(func=_lazy("shell", "cmd_clear"))

    p_shell = sub.add_parser("shell", help="Spawn a temporary subshell with selected secrets injected")
    p_shell.add_argument("targets", nargs="+", help="Groups, keys, group.KEY, or 'all'")
    p_shell.set_defaults(func=_lazy("runner", "cmd_shell"))

    p_shim = sub.add_parser("shim", help="List, create, or remove PATH wrapper shims that exec with scoped keys")
    p_shim.add_argument("tool", nargs="?", help="CLI executable name (omit to list shims)")
    p_shim.add_argument("targets", nargs="*", help="Groups, keys, group.KEY, or 'all'")
    p_shim.add_argument("-d", "--rm", dest="remove", metavar="TOOL", help="Remove a shim created by sec")
    p_shim.add_argument("--bin-dir", default=str(default_shim_bin_dir()), help="Target shim directory")
    p_shim.add_argument("--force", action="store_true", help="Overwrite an existing non-shim file")
    p_shim.set_defaults(func=_lazy("shell", "cmd_shim"))

    p_import = sub.add_parser("import", help="Import KEY=VALUE entries from a dotenv or shell file")
    p_import.add_argument("group", help="Target group name")
    p_import.add_argument("file", help="Path to source file (or '-' for stdin)")
    p_import.add_argument("--keys", help="Comma-separated subset of keys to import")
    p_import.add_argument("--dry-run", action="store_true", help="Show what would be imported without writing")
    p_import.add_argument("--overwrite", action="store_true", help="Overwrite existing keys in the target group")
    p_import.add_argument("--strict", action="store_true", help="Reject unsupported assignments and missing requested keys")
    p_import.set_defaults(func=_lazy("mutate", "cmd_import"))

    p_link = sub.add_parser("link", help="List, add, or remove group/key link references")
    p_link.add_argument("group", nargs="?", help="Composite/target group name")
    p_link.add_argument("targets", nargs="*", help="Link targets: group, KEY, or group.KEY")
    p_link.add_argument(
        "-d",
        "--rm",
        "--remove",
        action="store_true",
        dest="remove",
        help="Remove specified links (or clear all links for group)",
    )
    p_link.set_defaults(func=_lazy("mutate", "cmd_link"))

    p_check = sub.add_parser("check", help="Validate key permissions, encryption, and metadata consistency")
    p_check.set_defaults(func=_lazy("store", "cmd_check"))

    return parser


def main(argv: list[str] | None = None) -> int:
    raw_argv = list(sys.argv[1:] if argv is None else argv)
    if raw_argv:
        subcmd = raw_argv[0]
        if subcmd == "_shim":
            from .shell import cmd_shim_exec

            return cmd_shim_exec(raw_argv[1:])
        if subcmd == "hook":
            from .shell import try_fast_hook

            rc = try_fast_hook(raw_argv[1:])
            if rc is not None:
                return rc
        elif subcmd == "exec" and len(raw_argv) >= 2 and not raw_argv[1].startswith("-"):
            from .runner import run_exec

            return run_exec(raw_argv[1], raw_argv[2:])
    parser = build_parser()
    args = parser.parse_args(raw_argv)
    writing = args.subcommand in {"init", "set", "unset", "rm", "import", "edit"} or (
        args.subcommand == "link" and (args.remove or args.targets)
    )
    if writing and not getattr(args, "dry_run", False):
        from .transaction import write_lock

        try:
            with write_lock(initialize=args.subcommand == "init"):
                return args.func(args)
        except OSError as exc:
            from .common import die

            die(f"store update failed: {exc}")
    return args.func(args)
