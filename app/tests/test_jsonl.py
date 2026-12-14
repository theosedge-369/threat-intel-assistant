"""JSONL daily-log output-format tests."""
import json

from src import jsonl_log


def test_append_writes_one_valid_json_line(tmp_path):
    record = {"url": "https://x/1", "title": "T", "triage": {"tier": "DAILY"}}
    path = jsonl_log.append_triage_record(record, log_dir=tmp_path)
    assert path.exists()
    lines = path.read_text(encoding="utf-8").splitlines()
    assert len(lines) == 1
    parsed = json.loads(lines[0])
    assert parsed["url"] == "https://x/1"
    assert parsed["triage"]["tier"] == "DAILY"


def test_append_accumulates_lines(tmp_path):
    jsonl_log.append_triage_record({"n": 1}, log_dir=tmp_path)
    jsonl_log.append_triage_record({"n": 2}, log_dir=tmp_path)
    path = jsonl_log.log_path_for_today(tmp_path)
    lines = path.read_text(encoding="utf-8").splitlines()
    assert len(lines) == 2
    assert json.loads(lines[0])["n"] == 1
    assert json.loads(lines[1])["n"] == 2


def test_log_filename_is_dated_jsonl(tmp_path):
    path = jsonl_log.log_path_for_today(tmp_path)
    assert path.name.startswith("triage-")
    assert path.name.endswith(".jsonl")
    # triage-YYYY-MM-DD.jsonl
    datepart = path.name[len("triage-"):-len(".jsonl")]
    assert len(datepart) == 10 and datepart[4] == "-" and datepart[7] == "-"
