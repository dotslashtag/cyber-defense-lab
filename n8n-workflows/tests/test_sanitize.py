"""Tests for the n8n export sanitizer. Fake secrets are assembled at runtime so this file
itself never contains a secret-shaped string (keeps the gitleaks scan clean)."""
import importlib.util
import json
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location("sanitize", ROOT / "sanitize.py")
sanitize = importlib.util.module_from_spec(spec)
spec.loader.exec_module(sanitize)

FAKE_SLACK = "xo" + "xb-" + "1234567890-abcdefghijkl"
FAKE_HEX = "ab" * 20
FAKE_CHANNEL = "C0" + "ABCDEF1234"
FAKE_USER = "U0" + "ABCDE1234"


def raw_workflow():
    return {
        "id": "WfId123", "versionId": "v-1", "active": True, "pinData": {"x": [1]},
        "meta": {"instanceId": "inst"}, "tags": [{"id": "t1", "name": "soar"}],
        "name": "Demo", "settings": {"executionOrder": "v1", "errorWorkflow": "Err123"},
        "connections": {"Webhook": {"main": [[{"node": "Post", "type": "main", "index": 0}]]}},
        "nodes": [
            {"id": "n1", "webhookId": "hook-uuid", "name": "Webhook",
             "type": "n8n-nodes-base.webhook", "parameters": {"path": "wazuh"}},
            {"id": "n2", "name": "Post", "type": "n8n-nodes-base.httpRequest",
             "credentials": {"slackApi": {"id": "cred1", "name": "SOC SOAR Bot"}},
             "parameters": {"url": "http://10.10.1.6:9000/api/v1/alert",
                            "headerParameters": {"parameters": [
                                {"name": "X-Webhook-Token", "value": "plain-value"},
                                {"name": "Content-Type", "value": "application/json"}]}}},
            {"id": "n3", "name": "Code", "type": "n8n-nodes-base.code",
             "parameters": {"jsCode": f"const ch = '{FAKE_CHANNEL}';\nconst t = '{FAKE_SLACK}';\n"
                                      f"const h = '{FAKE_HEX}';\nconst approvers = ['{FAKE_USER}'];\n"
                                      "const k = $env.SIGNING_KEY;"}},
            {"id": "n4", "name": "Enrich", "type": "n8n-nodes-base.executeWorkflow",
             "parameters": {"workflowId": {"__rl": True, "value": "Abc123",
                                           "cachedResultName": "SOAR Enrich IP"}}},
        ],
    }


def test_drops_instance_metadata_and_ids():
    clean, _ = sanitize.sanitize(raw_workflow())
    assert set(clean) == {"name", "nodes", "connections", "settings"}
    assert clean["settings"] == {"executionOrder": "v1"}
    for node in clean["nodes"]:
        assert "id" not in node and "webhookId" not in node


def test_credentials_keep_type_only():
    clean, _ = sanitize.sanitize(raw_workflow())
    assert clean["nodes"][1]["credentials"] == {"slackApi": {"name": "<slackApi credential>"}}


def test_sensitive_headers_redacted_others_kept():
    clean, _ = sanitize.sanitize(raw_workflow())
    headers = {h["name"]: h["value"] for h in clean["nodes"][1]["parameters"]["headerParameters"]["parameters"]}
    assert headers == {"X-Webhook-Token": "<REDACTED>", "Content-Type": "application/json"}


def test_code_secrets_and_channel_ids_redacted_env_refs_kept():
    clean, findings = sanitize.sanitize(raw_workflow())
    code = clean["nodes"][2]["parameters"]["jsCode"]
    assert FAKE_SLACK not in code and FAKE_HEX not in code and FAKE_CHANNEL not in code
    assert FAKE_USER not in code and "U0SLACKUSER" in code
    assert "C0SLACKCHANNEL" in code and "$env.SIGNING_KEY" in code
    assert {f.split(": ")[1] for f in findings} == {"slack token", "long hex"}


def test_subworkflow_reference_keeps_name_only():
    clean, _ = sanitize.sanitize(raw_workflow())
    ref = clean["nodes"][3]["parameters"]["workflowId"]
    assert ref["value"] == "<workflow: SOAR Enrich IP>" and "Abc123" not in json.dumps(clean)


def test_lab_ip_and_connections_kept():
    clean, _ = sanitize.sanitize(raw_workflow())
    assert clean["nodes"][1]["parameters"]["url"] == "http://10.10.1.6:9000/api/v1/alert"
    assert clean["connections"] == raw_workflow()["connections"]


def test_check_flags_raw_and_passes_clean():
    assert sanitize.check(raw_workflow())
    clean, _ = sanitize.sanitize(raw_workflow())
    assert sanitize.check(clean) == []


def test_published_workflows_are_clean():
    files = sorted((ROOT / "workflows").glob("*.json"))
    for path in files:
        assert sanitize.check(json.loads(path.read_text(encoding="utf-8"))) == [], path.name


# --------------------------------------------------------------------------------------------
# Regression tests for bypasses found by the security audit: each fake secret below survived
# sanitize() and passed check() before the fix.

PEM_BEGIN = "-----BEGIN " + "PRIVATE KEY-----"
PEM_END = "-----END " + "PRIVATE KEY-----"
FAKE_PEM_BODY = "MIIEvQIBADANBgkqhkiG9w0BAQEFAASC" + "BKcwggSjAgEAAoIBAQDfakefakefake"
FAKE_API_KEY = "Zx9Q" * 10  # 40 chars, not hex; low entropy keeps gitleaks quiet
FAKE_XAPP = "xa" + "pp-1-A0123456789-1234567890123-abcdef"
FAKE_XOXE = "xo" + "xe.xoxp-1-abcdefghijklmnop"
FAKE_USER_NO_ZERO = "U4" + "ABCDE123"
FAKE_CHANNEL_NO_ZERO = "C1" + "A2B3C4D5"


def code_node(js, name="Code"):
    return {"name": name, "type": "n8n-nodes-base.code", "parameters": {"jsCode": js}}


def http_node(params, name="Post"):
    return {"name": name, "type": "n8n-nodes-base.httpRequest", "parameters": params}


def workflow(*nodes):
    return {"name": "Regression", "nodes": list(nodes), "connections": {}, "settings": {}}


def clean_text(wf):
    clean, findings = sanitize.sanitize(wf)
    return clean, json.dumps(clean), findings


def test_private_key_whole_block_redacted():
    pem = f"{PEM_BEGIN}\n{FAKE_PEM_BODY}\n{PEM_END}"
    clean, text, findings = clean_text(workflow(code_node(f"const key = `{pem}`;")))
    assert FAKE_PEM_BODY not in text and "PRIVATE KEY" not in text
    assert "const key = `<REDACTED>`;" in clean["nodes"][0]["parameters"]["jsCode"]
    assert any(f.endswith("private key") for f in findings)
    assert sanitize.check(clean) == []


def test_private_key_without_end_line_redacted_to_end_of_value():
    _, text, _ = clean_text(workflow(code_node(f"const key = '{PEM_BEGIN}\\n{FAKE_PEM_BODY}")))
    assert FAKE_PEM_BODY not in text and "PRIVATE KEY" not in text


def test_leftover_pem_marker_fails_check():
    # A key split across two fields leaves an END line that sanitize cannot pair with a BEGIN:
    # check() must fail closed instead of passing.
    clean, _, _ = clean_text(workflow(code_node(f"const tail = '{FAKE_PEM_BODY}\\n{PEM_END}';")))
    assert "secret pattern: private key marker" in sanitize.check(clean)


def test_prefixed_secret_names_redacted_name_kept():
    js = (f"const MISP_API_KEY = '{FAKE_API_KEY}';\n"
          f"const cfg = {{ signingSecret: \"{FAKE_API_KEY}\", client_secret: '{FAKE_API_KEY}' }};")
    clean, text, _ = clean_text(workflow(code_node(js)))
    code = clean["nodes"][0]["parameters"]["jsCode"]
    assert FAKE_API_KEY not in text
    assert "const MISP_API_KEY = '<REDACTED>';" in code
    assert 'signingSecret: "<REDACTED>"' in code and "client_secret: '<REDACTED>'" in code
    assert sanitize.check(clean) == []


def test_quoted_json_key_secret_redacted_in_expression_body():
    body = "={{ JSON.stringify({ \"api_key\": \"" + FAKE_API_KEY + "\", value: $json.ioc }) }}"
    clean, text, _ = clean_text(workflow(http_node({"body": body})))
    assert FAKE_API_KEY not in text
    assert '"api_key": "<REDACTED>"' in clean["nodes"][0]["parameters"]["body"]
    assert sanitize.check(clean) == []


def test_body_parameters_redacted_by_name():
    params = {"bodyParameters": {"parameters": [
        {"name": "api_key", "value": FAKE_API_KEY},
        {"name": "client_secret", "value": FAKE_API_KEY},
        {"name": "agents_list", "value": "={{ $json.agent_id }}"}]}}
    clean, text, _ = clean_text(workflow(http_node(params)))
    values = {p["name"]: p["value"]
              for p in clean["nodes"][0]["parameters"]["bodyParameters"]["parameters"]}
    assert FAKE_API_KEY not in text
    assert values == {"api_key": "<REDACTED>", "client_secret": "<REDACTED>",
                      "agents_list": "={{ $json.agent_id }}"}
    assert sanitize.check(clean) == []


def test_raw_json_headers_and_body_redacted_by_key():
    params = {"jsonHeaders": json.dumps({"Authorization": "Token " + FAKE_API_KEY,
                                         "Accept": "application/json"}),
              "jsonBody": json.dumps({"auth": {"password": FAKE_API_KEY}, "limit": 20})}
    clean, text, _ = clean_text(workflow(http_node(params)))
    p = clean["nodes"][0]["parameters"]
    assert FAKE_API_KEY not in text
    assert json.loads(p["jsonHeaders"]) == {"Authorization": "<REDACTED>", "Accept": "application/json"}
    assert json.loads(p["jsonBody"]) == {"auth": "<REDACTED>", "limit": 20}
    assert sanitize.check(clean) == []


def test_check_flags_unredacted_named_parameters():
    # A hand-edited file that skipped sanitize must fail --check even when the value
    # matches no generic secret pattern.
    wf = workflow(http_node({
        "bodyParameters": {"parameters": [{"name": "api_key", "value": "short1"}]},
        "jsonHeaders": json.dumps({"X-Api-Key": "short2"})}))
    problems = sanitize.check(wf)
    assert "node 'Post': bodyParameters 'api_key' not redacted" in problems
    assert "node 'Post': jsonHeaders.X-Api-Key not redacted" in problems


def test_env_references_and_expressions_are_kept():
    js = "const MISP_API_KEY = $env.MISP_API_KEY;\nconst token = '={{ $json.token }}';"
    clean, _, findings = clean_text(workflow(code_node(js)))
    assert clean["nodes"][0]["parameters"]["jsCode"] == js and findings == []


def test_newer_slack_token_formats_redacted():
    clean, text, _ = clean_text(workflow(code_node(f"const a = '{FAKE_XAPP}';\nconst r = '{FAKE_XOXE}';")))
    assert FAKE_XAPP not in text and FAKE_XOXE not in text
    assert sanitize.check(clean) == []


def test_slack_ids_without_zero_replaced_plain_words_kept():
    js = (f"const AUTHORIZED_USERS = ['{FAKE_USER_NO_ZERO}'];\nconst ch = '{FAKE_CHANNEL_NO_ZERO}';\n"
          "const scenario = 'TRANSPORTS' + 'WINDOWS_HIGH' + 'DCSYNC';")
    clean, text, _ = clean_text(workflow(code_node(js)))
    code = clean["nodes"][0]["parameters"]["jsCode"]
    assert FAKE_USER_NO_ZERO not in text and FAKE_CHANNEL_NO_ZERO not in text
    assert "['U0SLACKUSER']" in code and "'C0SLACKCHANNEL'" in code
    assert "'TRANSPORTS' + 'WINDOWS_HIGH' + 'DCSYNC'" in code
    assert sanitize.check(clean) == []
    assert "Slack user or workspace id present" in sanitize.check(workflow(code_node(js)))


def test_cli_end_to_end_publishes_no_fake_secret(tmp_path):
    pem = f"{PEM_BEGIN}\n{FAKE_PEM_BODY}\n{PEM_END}"
    raw = workflow(
        code_node(f"const MISP_API_KEY = '{FAKE_API_KEY}';\nconst key = `{pem}`;"),
        http_node({"bodyParameters": {"parameters": [{"name": "api_key", "value": FAKE_API_KEY}]}}))
    src, out = tmp_path / "raw.json", tmp_path / "clean.json"
    src.write_text(json.dumps(raw), encoding="utf-8")
    assert sanitize.main([str(src), "-o", str(out)]) == 0
    published = out.read_text(encoding="utf-8")
    for secret in (FAKE_API_KEY, FAKE_PEM_BODY, PEM_END):
        assert secret not in published
    assert sanitize.main(["--check", str(out)]) == 0
