from __future__ import annotations

import json
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import jsonschema
import pytest

from examples.local_demo import DemoHandler
from tools.batch_audit import (
    MAX_TARGETS,
    BatchError,
    TargetSpec,
    build_payload,
    load_targets,
    main,
)


class BrokenHTTPHandler(BaseHTTPRequestHandler):
    def do_GET(self) -> None:  # noqa: N802 - stdlib callback name
        self.wfile.write(b"NOT HTTP\r\n\r\n")
        self.wfile.flush()
        self.close_connection = True

    def log_message(self, format: str, *args: object) -> None:
        pass


@pytest.fixture(scope="module")
def demo_url() -> str:
    server = ThreadingHTTPServer(("127.0.0.1", 0), DemoHandler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        host, port = server.server_address
        yield f"http://{host}:{port}"
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=2)


def write_config(path: Path, targets: list[dict[str, object]]) -> None:
    path.write_text(
        json.dumps({"schema_version": 1, "targets": targets}),
        encoding="utf-8",
    )


def test_load_targets_resolves_paths_and_preserves_order(tmp_path) -> None:
    config = tmp_path / "targets.json"
    write_config(
        config,
        [
            {
                "name": "first",
                "url": "https://example.com",
                "timeout": 5,
                "baseline": "baselines/first.json",
                "save_baseline": "baselines/first.json",
            },
            {"name": "second", "url": "https://example.org"},
        ],
    )

    targets = load_targets(config)

    assert [target.name for target in targets] == ["first", "second"]
    assert targets[0].timeout == 5
    assert targets[0].baseline == tmp_path / "baselines/first.json"
    assert targets[1].location == "README.md"


@pytest.mark.parametrize(
    "payload",
    [
        {"schema_version": 2, "targets": []},
        {"schema_version": 1, "targets": []},
        {"schema_version": 1, "targets": [{}]},
        {
            "schema_version": 1,
            "targets": [{"name": "bad name", "url": "https://example.com"}],
        },
        {
            "schema_version": 1,
            "targets": [{"name": "target", "url": "https://example.com", "unknown": True}],
        },
        {
            "schema_version": 1,
            "targets": [{"name": "target", "url": "https://example.com", "timeout": True}],
        },
        {
            "schema_version": 1,
            "targets": [{"name": "target", "url": "https://example.com", "timeout": 61}],
        },
        {
            "schema_version": 1,
            "targets": [
                {"name": "same", "url": "https://example.com"},
                {"name": "same", "url": "https://example.org"},
            ],
        },
        {"schema_version": 1, "targets": [], "extra": True},
    ],
)
def test_load_targets_rejects_invalid_documents(tmp_path, payload) -> None:
    config = tmp_path / "targets.json"
    config.write_text(json.dumps(payload), encoding="utf-8")

    with pytest.raises(BatchError):
        load_targets(config)


def test_load_targets_enforces_count_symlink_and_file_limits(tmp_path, monkeypatch) -> None:
    config = tmp_path / "targets.json"
    write_config(
        config,
        [
            {"name": f"target-{index}", "url": "https://example.com"}
            for index in range(MAX_TARGETS + 1)
        ],
    )
    with pytest.raises(BatchError, match="1-64 targets"):
        load_targets(config)

    write_config(config, [{"name": "target", "url": "https://example.com"}])
    monkeypatch.setattr("tools.batch_audit.MAX_CONFIG_BYTES", 1)
    with pytest.raises(BatchError, match="exceeds 1 bytes"):
        load_targets(config)

    monkeypatch.setattr("tools.batch_audit.MAX_CONFIG_BYTES", 1024 * 1024)
    link = tmp_path / "linked.json"
    link.symlink_to(config)
    with pytest.raises(BatchError, match="Symbolic-link"):
        load_targets(link)


def test_batch_generates_aggregate_json_per_target_sarif_and_baselines(
    demo_url: str, tmp_path, capsys: pytest.CaptureFixture[str]
) -> None:
    baselines = tmp_path / "baselines"
    sarif = tmp_path / "sarif"
    baselines.mkdir()
    sarif.mkdir()
    config = tmp_path / "targets.json"
    summary = tmp_path / "summary.md"
    targets = [
        {
            "name": "secure",
            "url": f"{demo_url}/secure",
            "save_baseline": "baselines/secure.json",
            "location": "examples/nginx-headers.conf",
        },
        {
            "name": "insecure",
            "url": f"{demo_url}/insecure",
            "save_baseline": "baselines/insecure.json",
            "location": "examples/nginx-headers.conf",
        },
    ]
    write_config(config, targets)

    first_exit = main(
        [
            str(config),
            "--allow-private",
            "--jobs",
            "2",
            "--json",
            "--sarif-directory",
            str(sarif),
            "--summary",
            str(summary),
        ]
    )
    first_payload = json.loads(capsys.readouterr().out)

    assert first_exit == 0
    assert first_payload["summary"]["total"] == 2
    assert first_payload["summary"]["completed"] == 2
    assert first_payload["summary"]["failed"] == 0
    assert [target["name"] for target in first_payload["targets"]] == ["secure", "insecure"]
    assert (sarif / "secure.sarif").is_file()
    assert (sarif / "insecure.sarif").is_file()
    schema = json.loads(Path("tests/fixtures/sarif-schema-2.1.0.json").read_text(encoding="utf-8"))
    secure_document = json.loads((sarif / "secure.sarif").read_text(encoding="utf-8"))
    insecure_document = json.loads((sarif / "insecure.sarif").read_text(encoding="utf-8"))
    jsonschema.validate(secure_document, schema)
    jsonschema.validate(insecure_document, schema)
    secure_results = secure_document["runs"][0]["results"]
    assert [item["ruleId"] for item in secure_results] == ["technology_disclosure"]
    assert insecure_document["runs"][0]["properties"]["target"] == f"{demo_url}/insecure"
    assert "## HTTP security-header batch audit" in summary.read_text(encoding="utf-8")

    for target in targets:
        target["baseline"] = target["save_baseline"]
    write_config(config, targets)
    second_exit = main(
        [
            str(config),
            "--allow-private",
            "--json",
            "--fail-on-new",
            "medium",
        ]
    )
    second_payload = json.loads(capsys.readouterr().out)

    assert second_exit == 0
    assert second_payload["summary"]["new"] == 0
    assert all("baseline" in target for target in second_payload["targets"])

    threshold_exit = main([str(config), "--allow-private", "--fail-on", "medium"])
    capsys.readouterr()
    assert threshold_exit == 1


def test_batch_retains_successful_reports_when_another_target_fails(
    demo_url: str, tmp_path, capsys: pytest.CaptureFixture[str]
) -> None:
    config = tmp_path / "targets.json"
    write_config(
        config,
        [
            {"name": "working", "url": f"{demo_url}/secure"},
            {"name": "refused", "url": "http://127.0.0.1:1"},
        ],
    )

    exit_code = main([str(config), "--allow-private", "--json"])
    payload = json.loads(capsys.readouterr().out)

    assert exit_code == 2
    assert payload["summary"] == {
        "total": 2,
        "completed": 1,
        "failed": 1,
        "findings": 1,
        "new": 0,
        "resolved": 0,
    }
    assert payload["targets"][0]["status"] == "completed"
    assert payload["targets"][1]["status"] == "error"
    assert "Request failed" in payload["targets"][1]["error"]


def test_fail_on_new_requires_every_baseline_before_network_access(
    tmp_path, capsys: pytest.CaptureFixture[str]
) -> None:
    config = tmp_path / "targets.json"
    write_config(config, [{"name": "target", "url": "https://example.com"}])

    exit_code = main([str(config), "--fail-on-new", "medium"])

    assert exit_code == 2
    assert "requires a baseline for every target" in capsys.readouterr().err


def test_argument_and_output_directory_validation(
    tmp_path, capsys: pytest.CaptureFixture[str]
) -> None:
    config = tmp_path / "targets.json"
    write_config(config, [{"name": "target", "url": "https://example.com"}])

    assert main([str(config), "--jobs", "0"]) == 2
    assert "--jobs" in capsys.readouterr().err
    assert main([str(config), "--baseline-max-age", "0"]) == 2
    assert "--baseline-max-age" in capsys.readouterr().err
    assert main([str(config), "--sarif-directory", str(tmp_path / "missing")]) == 2
    assert "existing non-symlink directory" in capsys.readouterr().err


def test_incomplete_target_report_is_rejected() -> None:
    from tools.batch_audit import TargetReport

    with pytest.raises(BatchError, match="neither a result nor an error"):
        build_payload([TargetReport(TargetSpec("target", "https://example.com"))])


def test_case_insensitive_target_names_cannot_collide(tmp_path) -> None:
    config = tmp_path / "targets.json"
    write_config(
        config,
        [
            {"name": "Target", "url": "https://example.com"},
            {"name": "target", "url": "https://example.org"},
        ],
    )

    with pytest.raises(BatchError, match="Duplicate target name"):
        load_targets(config)


def test_parallel_targets_cannot_share_a_baseline_output(tmp_path) -> None:
    config = tmp_path / "targets.json"
    write_config(
        config,
        [
            {
                "name": "first",
                "url": "https://example.com",
                "save_baseline": "baselines/shared.json",
            },
            {
                "name": "second",
                "url": "https://example.org",
                "save_baseline": "baselines/shared.json",
            },
        ],
    )

    with pytest.raises(BatchError, match="share a baseline output"):
        load_targets(config)


@pytest.mark.parametrize("writer_first", [True, False])
def test_one_target_cannot_overwrite_another_targets_baseline_input(
    tmp_path, writer_first: bool
) -> None:
    writer = {
        "name": "writer",
        "url": "https://example.com",
        "baseline": "baselines/shared.json",
        "save_baseline": "baselines/shared.json",
    }
    reader = {
        "name": "reader",
        "url": "https://example.org",
        "baseline": "baselines/shared.json",
    }
    config = tmp_path / "targets.json"
    write_config(config, [writer, reader] if writer_first else [reader, writer])

    with pytest.raises(BatchError, match="writes the baseline read by"):
        load_targets(config)


def test_malformed_target_url_isolated_without_losing_successful_results(
    demo_url: str, tmp_path, capsys: pytest.CaptureFixture[str]
) -> None:
    config = tmp_path / "targets.json"
    write_config(
        config,
        [
            {"name": "working", "url": f"{demo_url}/secure"},
            {"name": "malformed", "url": "http://["},
        ],
    )

    exit_code = main([str(config), "--allow-private", "--json"])
    payload = json.loads(capsys.readouterr().out)

    assert exit_code == 2
    assert payload["summary"]["completed"] == 1
    assert payload["summary"]["failed"] == 1
    assert payload["targets"][0]["status"] == "completed"
    assert payload["targets"][1] == {
        "name": "malformed",
        "target": "http://[",
        "status": "error",
        "error": "The target URL is invalid",
    }


def test_symlinked_parent_aliases_cannot_hide_shared_baseline_output(tmp_path) -> None:
    real = tmp_path / "real"
    real.mkdir()
    alias = tmp_path / "alias"
    alias.symlink_to(real, target_is_directory=True)
    config = tmp_path / "targets.json"
    write_config(
        config,
        [
            {
                "name": "first",
                "url": "https://example.com",
                "save_baseline": "real/shared.json",
            },
            {
                "name": "second",
                "url": "https://example.org",
                "save_baseline": "alias/shared.json",
            },
        ],
    )

    with pytest.raises(BatchError, match="share a baseline output"):
        load_targets(config)


def test_symlinked_parent_aliases_cannot_hide_baseline_read_write_collision(tmp_path) -> None:
    real = tmp_path / "real"
    real.mkdir()
    alias = tmp_path / "alias"
    alias.symlink_to(real, target_is_directory=True)
    config = tmp_path / "targets.json"
    write_config(
        config,
        [
            {
                "name": "writer",
                "url": "https://example.com",
                "save_baseline": "real/shared.json",
            },
            {
                "name": "reader",
                "url": "https://example.org",
                "baseline": "alias/shared.json",
            },
        ],
    )

    with pytest.raises(BatchError, match="writes the baseline read by"):
        load_targets(config)


def test_http_protocol_failure_is_isolated_from_successful_targets(
    demo_url: str, tmp_path, capsys: pytest.CaptureFixture[str]
) -> None:
    server = ThreadingHTTPServer(("127.0.0.1", 0), BrokenHTTPHandler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    host, port = server.server_address
    config = tmp_path / "targets.json"
    write_config(
        config,
        [
            {"name": "working", "url": f"{demo_url}/secure"},
            {"name": "broken-protocol", "url": f"http://{host}:{port}"},
        ],
    )
    try:
        exit_code = main([str(config), "--allow-private", "--json"])
        payload = json.loads(capsys.readouterr().out)
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=2)

    assert exit_code == 2
    assert payload["summary"]["completed"] == 1
    assert payload["summary"]["failed"] == 1
    assert payload["targets"][0]["status"] == "completed"
    assert payload["targets"][1]["status"] == "error"
    assert payload["targets"][1]["error"].startswith("Request failed:")
