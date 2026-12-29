"""CLI for the Full-Stack implementation (FS 3.6).

Result-type commands follow amendment ch.9: ``audit`` prints the
``AuditResult`` dict and exits by ``ok``; ``recover`` prints the
``RecoverResult`` (status / record / error) and exits 0 only for
``recovered`` / ``already_finished``, 1 for ``running_refused`` /
``invalid_input`` (amendment 12.3).  Identification of the recover
target happens read-only inside ``recover_run``, before any lock
file or recovery record is created, so an unidentifiable target is
left completely untouched.
"""
from __future__ import annotations

import argparse
import json
import shutil
import sys
from pathlib import Path

from .config import ConfigError, load_config
from .persistence import recover_run
from .report import audit_run, write_summary_and_report
from .runner import Runner, static_checks, validate_only
from .safety import exit_code_for


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="agentburner-fullstack")
    sub = parser.add_subparsers(dest="command", required=True)
    sub.add_parser("doctor")
    p = sub.add_parser("validate"); p.add_argument("config")
    p = sub.add_parser("preflight"); p.add_argument("config")
    p = sub.add_parser("run"); p.add_argument("config")
    p.add_argument("--output", default="runs")
    p = sub.add_parser("audit"); p.add_argument("run_dir")
    p = sub.add_parser("report"); p.add_argument("run_dir")
    p = sub.add_parser("recover"); p.add_argument("run_dir")
    p = sub.add_parser("inspect"); p.add_argument("run_dir")
    p.add_argument("--episode", default=None)
    p = sub.add_parser("review"); p.add_argument("run_dir"); p.add_argument("review_file")
    p = sub.add_parser("compare"); p.add_argument("run_dir_a"); p.add_argument("run_dir_b")
    args = parser.parse_args(argv)

    try:
        if args.command == "doctor":
            print(json.dumps({
                "python": sys.version.split()[0],
                "bubblewrap": shutil.which("bwrap"),
                "docker": shutil.which("docker"),
                "git": shutil.which("git"),
                "billing": "none (doctor does not launch the harness)",
            }, indent=2))
            return 0
        if args.command == "validate":
            errors = validate_only(args.config)
            if errors:
                for e in errors:
                    print(f"error: {e}", file=sys.stderr)
                return 1
            for w in load_config(args.config).warnings:
                print(f"warning: {w}", file=sys.stderr)
            print("valid")
            return 0
        if args.command == "preflight":
            print("preflight may incur cost with a real harness",
                  file=sys.stderr)
            cfg = load_config(args.config)
            errors = static_checks(cfg)
            if errors:
                for e in errors:
                    print(f"error: {e}", file=sys.stderr)
                return 1
            runner = Runner(cfg, Path("."))
            adapter = runner._make_adapter(Path("."))
            _capabilities, probe_error = adapter.probe()
            if probe_error is not None:
                print(f"error: probe failed: {probe_error.message}",
                      file=sys.stderr)
                return 1
            result = runner.preflight(adapter)
            print(json.dumps(result, indent=2))
            return 0 if result["ok"] else 1
        if args.command == "run":
            cfg = load_config(args.config)
            runner = Runner(cfg, args.output)
            summary = runner.run()
            print(json.dumps({
                "run_id": summary["run_id"],
                "run_dir": summary["run_dir"],
                "execution_status": summary["execution_status"],
                "terminal_reason": summary["terminal_reason"],
                "planned": summary["planned"],
                "committed": summary["committed"],
                "achieved": summary["achieved"],
                "not_achieved": summary["not_achieved"],
                "not_evaluable": summary["not_evaluable"],
            }, indent=2))
            return int(summary["exit_code"])
        if args.command == "audit":
            result = audit_run(args.run_dir)
            print(json.dumps(result.to_dict(), indent=2))
            return 0 if result.ok else 1
        if args.command == "report":
            summary = write_summary_and_report(args.run_dir)
            print(json.dumps({
                "run_id": summary.get("run_id"),
                "terminal_reason": summary.get("terminal_reason"),
                "audit_integrity": summary.get("audit_integrity"),
                "run_completeness": summary.get("run_completeness"),
            }, indent=2))
            return 0
        if args.command == "recover":
            result = recover_run(Path(args.run_dir))
            print(json.dumps({
                "status": result.status,
                "record": result.record,
                "error": (result.error.to_dict()
                          if result.error is not None else None),
            }, indent=2, default=str))
            return 0 if result.status in (
                "recovered", "already_finished") else 1
        if args.command == "inspect":
            run_dir = Path(args.run_dir)
            manifest = json.loads(
                (run_dir / "manifest.json").read_text(encoding="utf-8"))
            out = {"run_id": manifest.get("run_id"),
                   "config": manifest.get("config")}
            if args.episode:
                events = [json.loads(line) for line in
                          (run_dir / "events.jsonl").read_text(
                              encoding="utf-8").splitlines() if line.strip()]
                out["episode_events"] = [
                    e for e in events if e.get("episode_id") == args.episode]
            print(json.dumps(out, indent=2, default=str))
            return 0
        if args.command in ("review", "compare"):
            print(f"{args.command}: not_supported in Phase 1", file=sys.stderr)
            return 1
    except ConfigError as exc:
        for e in exc.errors:
            print(f"error: {e}", file=sys.stderr)
        return 1
    except KeyboardInterrupt:
        return 130
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
