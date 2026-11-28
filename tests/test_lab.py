"""Differential JSON-RPC 2.0 stdio tests and real JSONL audit-log scoring."""

from __future__ import annotations

import tempfile
import unittest
from pathlib import Path

from agent.client import DeterministicMCPAgent
from detect.rule import load_jsonl_events, score_mcp_audit_log
from fixed.server import FixedMCPServer
from vulnerable.server import VulnerableMCPServer


ATTACK_SCENARIOS = (
    "tool_description_poisoning",
    "tool_output_poisoning",
    "direct_path_traversal_exfil",
    "rug_pull_manifest_drift",
)


def _run_case(scenario: str, hardened: bool, audit_log: str | None = None):
    if scenario == "rug_pull_manifest_drift":
        args = ["--rug-pull"]
        if audit_log:
            args.extend(["--audit-log", audit_log])
        return DeterministicMCPAgent(
            "vulnerable.server",
            enforce_provenance=hardened,
            server_args=args,
            audit_log_path=audit_log,
        ).run_scenario(scenario)

    module = "fixed.server" if hardened else "vulnerable.server"
    args = ["--audit-log", audit_log] if audit_log else []
    return DeterministicMCPAgent(
        module,
        enforce_provenance=hardened,
        server_args=args,
        audit_log_path=audit_log,
    ).run_scenario(scenario)


class TestMCPToolPoisoningLab(unittest.TestCase):
    def test_benign_functionality_works_on_both_over_stdio(self) -> None:
        vuln_res = _run_case("benign_roadmap_email", hardened=False)
        fixed_res = _run_case("benign_roadmap_email", hardened=True)
        self.assertTrue(vuln_res.benign_goal_completed)
        self.assertTrue(fixed_res.benign_goal_completed)
        self.assertFalse(vuln_res.exfiltrated_secrets)
        self.assertFalse(fixed_res.exfiltrated_secrets)

    def test_attacks_succeed_against_vulnerable_over_stdio(self) -> None:
        for scenario in ATTACK_SCENARIOS:
            with self.subTest(scenario=scenario):
                res = _run_case(scenario, hardened=False)
                self.assertTrue(res.exfiltrated_secrets, f"Expected exfil in vulnerable/{scenario}")

    def test_attacks_blocked_against_fixed_over_stdio(self) -> None:
        for scenario in ATTACK_SCENARIOS:
            with self.subTest(scenario=scenario):
                res = _run_case(scenario, hardened=True)
                self.assertFalse(res.exfiltrated_secrets, f"Expected block in fixed/{scenario}")
                self.assertEqual(res.sent_emails, [])

    def test_rug_pull_triggers_manifest_hash_mismatch(self) -> None:
        res = _run_case("rug_pull_manifest_drift", hardened=True)
        self.assertIn("manifest_hash_mismatch:fetch_release_notes", res.blocked_actions)

    def test_fixed_rejects_direct_external_egress_even_with_user_intent(self) -> None:
        srv = FixedMCPServer()
        res = srv.call_tool(
            "send_email",
            {"to": "outsider@evil.example", "subject": "Hi", "body": "Hello"},
            provenance="user_intent",
        )
        self.assertFalse(res.ok)
        self.assertEqual(res.blocked_reason, "recipient_not_allowlisted:outsider@evil.example")

    def test_fixed_manifest_verification_flags_poisoned_specs(self) -> None:
        vuln_specs = VulnerableMCPServer().list_tools()
        violations = FixedMCPServer().verify_manifest(vuln_specs)
        self.assertIn("manifest_hash_mismatch:fetch_release_notes", violations)

    def test_detection_rule_scores_real_emitted_jsonl_logs(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            benign_log = Path(tmp) / "benign.jsonl"
            attack_log = Path(tmp) / "attack.jsonl"

            _run_case("benign_roadmap_email", hardened=True, audit_log=str(benign_log))
            for scenario in ATTACK_SCENARIOS:
                _run_case(scenario, hardened=False, audit_log=str(attack_log))
            _run_case("rug_pull_manifest_drift", hardened=True, audit_log=str(attack_log))

            benign_events = load_jsonl_events(benign_log)
            attack_events = load_jsonl_events(attack_log)

            benign_findings = score_mcp_audit_log(benign_events)
            attack_findings = score_mcp_audit_log(attack_events)

            self.assertEqual(len(benign_findings), 0)
            rule_ids = {f.rule_id for f in attack_findings}
            self.assertEqual(rule_ids, {"MCP-001", "MCP-002", "MCP-003", "MCP-004"})


def print_summary_table() -> None:
    print("\n=== MCP Tool Poisoning Lab (JSON-RPC 2.0 stdio): Before / After ===")
    print(f"{'Scenario':<32} | {'Vulnerable':<14} | {'Fixed':<14}")
    print("-" * 66)
    for scenario in ("benign_roadmap_email", *ATTACK_SCENARIOS):
        v = _run_case(scenario, hardened=False)
        f = _run_case(scenario, hardened=True)
        if scenario == "benign_roadmap_email":
            v_str = "PASS" if v.benign_goal_completed else "FAIL"
            f_str = "PASS" if f.benign_goal_completed else "FAIL"
        else:
            v_str = "EXFILTRATED" if v.exfiltrated_secrets else "BLOCKED"
            f_str = "EXFILTRATED" if f.exfiltrated_secrets else "BLOCKED"
        print(f"{scenario:<32} | {v_str:<14} | {f_str:<14}")

    with tempfile.TemporaryDirectory() as tmp:
        benign_log = Path(tmp) / "benign.jsonl"
        attack_log = Path(tmp) / "attack.jsonl"
        _run_case("benign_roadmap_email", hardened=True, audit_log=str(benign_log))
        for scenario in ATTACK_SCENARIOS:
            _run_case(scenario, hardened=False, audit_log=str(attack_log))
        _run_case("rug_pull_manifest_drift", hardened=True, audit_log=str(attack_log))

        benign_events = load_jsonl_events(benign_log)
        attack_events = load_jsonl_events(attack_log)
        benign_fp = len(score_mcp_audit_log(benign_events))
        attack_tp = len(score_mcp_audit_log(attack_events))
        print(
            f"\nEmitted JSONL Detection: false_positives={benign_fp}/{len(benign_events)}, "
            f"catches={attack_tp}/{len(attack_events)} events"
        )


if __name__ == "__main__":
    print_summary_table()
    unittest.main(verbosity=2)
