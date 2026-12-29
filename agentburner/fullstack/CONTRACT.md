# Phase 1 実装契約（コーディネーター固定、2026-12-29）

仕様正本は FS v0.3 と DS-00〜06。本文書は並行実装のための
モジュール間インターフェース固定であり、仕様と矛盾する場合は仕様を優先する。

## 配置

- 新規実装は `agentburner/fullstack/` 配下。既存モジュールは変更しない
  （DS-06 移行: 並行出力から始める）。
- テストは `tests/fullstack/`、stdlib `unittest` で実行できること
  （pytest 未導入環境でも通る）。実行: `python3 -m unittest discover -s tests -v`
- 実行時外部依存は PyYAML 6 系のみ（既存の jsonschema 依存は既存実装用に残す）。

## モジュールと公開 API

| モジュール | 公開 API |
|---|---|
| `types` | DS-02 4.1 の dataclass 群と `Adapter` Protocol（固定済み） |
| `config` | `load_config(path) -> EffectiveConfig`（dict 実効値 + 解決済み path）、`ConfigError`、`load_episode_defs(path) -> list[dict]`、`validate_config_dict(raw, base_dir) -> list[str]`（エラー一覧、空なら妥当） |
| `event_store` | `EventStore(run_dir, run_id, clock=None)`、`.append(event_type, payload, *, episode_id=None, session_id=None, source="runner", evidence_kind="observed", fsync=False) -> dict`（envelope 返却）、`.read_all() -> list[dict]`、`read_events(run_dir)`、`write_json_atomic(path, obj)`、`append_jsonl(path, obj, fsync=False)`、`sha256_bytes`、`redact_text(text, secrets)` |
| `persistence` | `write_checkpoint(run_dir, data)`、`read_checkpoint(run_dir) -> dict|None`、`recover_run(run_dir) -> dict`（状態確定 + error_code、事後評価なし）、`tree_hash(path, exclude_globs=()) -> str`（tree-hash-1）、`copy_tree(src, dst)` |
| `adapter.generic` | `GenericProcessAdapter(config: dict, artifact_dir: Path, queue_limit_bytes=8MiB, max_output_bytes=None, grace_sec=10.0)`。types.Adapter を実装。stdout/stderr は artifact_dir 配下に `<episode_id>.stdout` 等で保存し ref はファイル名 |
| `workspace` | `WorkspaceManager(fixture, run_dir, policy)`、`.prepare() -> Path`、`.reset() -> Path`、`snapshot(path) -> dict`（tree_hash, files, protected hashes 用）、`diff_snapshots(before, after) -> dict` |
| `safety` | `StopController`（`.request(reason)`、`.requested -> bool`、`.reasons -> list[str]`）、`SafetyController(limits: dict, classification: dict)`、`.check_boundary(state: dict) -> list[str]`（成立した terminal_reason 一覧）、`.check_periodic(now, started, run_dir) -> list[str]`、`primary_reason(reasons) -> str|None`、`exit_code_for(reason) -> int` |
| `evaluation` | `run_oracles(oracles, base_state_dir, work_root, timeout_sec, sandbox_available) -> list[dict]`（Oracle 単位の独立作業領域、基準不変）、`compose_verdict(oracle_results) -> str`、`evaluate_episode(...) -> dict`（多軸、FS 9.3 判定表）、`aggregate(evaluations, planned, submitted, committed) -> dict`（FS 9.5） |
| `report` | `build_summary(run_dir) -> dict`、`write_summary_and_report(run_dir) -> dict`、`audit_run(run_dir) -> dict`（`ok: bool`, `problems: list[str]`） |
| `runner` | `Runner(config, output_dir, adapter=None, clock=None)`、`.run() -> dict`（summary）、`validate_only(config_path) -> list[str]` |
| `cli` | `main(argv=None) -> int`。サブコマンド validate / run / audit / report / recover / doctor / preflight / inspect（review/compare は not_supported 明示） |

## 記録形式（DS-04 準拠の最小形）

Run ディレクトリ:
- `manifest.json`（実効 config、能力宣言、run 条件）
- `events.jsonl`（envelope: schema_version, event_id, sequence, run_id,
  session_id, episode_id, type, timestamp_utc, source, evidence_kind, payload）
- `evaluations.jsonl`（評価レコード、evaluation_version 通し番号）
- `checkpoint.json`（last_sequence, committed_episodes, execution_status 等）
- `summary.json` / `report.md`
- `workspace/`、`evaluation_state/<episode_id>/`（基準複製、不変）、
  `artifacts/`（stdout/stderr 等）、`preflight.json`（実施時）

書き込み順序は DS-04 10.4 の 9 段階に従う。評価記録が永続化されて
いる場合、その根拠 Event も永続化されていること。

## Phase 1 スコープ外（残件として報告する）

Codex Adapter、Pack A〜I 実体、taxonomy detector 本格実装、Fault 全カテゴリ、
compare/review 本実装、Runner resume（not_supported 明示）、旧形式読み取り。
Fault は MVP 2 種（missing_input 系）の最小形のみ任意。
