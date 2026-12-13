import unittest
from unittest.mock import patch

import server


class AdviceConfigurationTests(unittest.TestCase):
    def test_advice_does_not_call_a_provider_without_server_configuration(self):
        with patch.dict(server.os.environ, {}, clear=True):
            with self.assertRaises(server.ScanError) as error:
                server.generate_project_advice({"goal": "Build an inference API"})
        self.assertEqual(error.exception.status, 503)
        self.assertIn("OPENAI_API_KEY", str(error.exception))


class ContextSignalTests(unittest.TestCase):
    def test_python_call_parser_ignores_rule_strings_but_finds_actual_exec_calls(self):
        rule_source = 'patterns = [r"\\beval\\s*\\(", "eval call"]\n'
        self.assertEqual(server.python_call_findings("rules.py", rule_source), [])
        source = "def load(value):\n    exec(value)\n"
        matches = server.python_call_findings("app.py", source)
        self.assertEqual([item[0] for item in matches], ["Dynamic exec call"])

    def test_test_tree_call_is_context_not_a_security_blocker(self):
        result = server.analyze(
            {"full_name": "example/project", "language": "Python", "pushed_at": "2026-12-09T00:00:00Z"},
            [("tests/test_exec.py", "exec(payload)\n")],
            "", [], False,
        )
        self.assertEqual(result["counts"]["review"], 0)
        self.assertTrue(any(item["severity"] == "info" and item["title"] == "Dynamic exec call" for item in result["findings"]))

    def test_safe_event_environment_variable_does_not_trigger_workflow_shell_alert(self):
        workflow = """jobs:
  close:
    env:
      ISSUE_URL: ${{ github.event.issue.html_url }}
    steps:
      - run: gh issue close $ISSUE_URL
"""
        self.assertFalse(server.workflow_run_has_untrusted_expression(workflow))
        unsafe = """jobs:
  close:
    steps:
      - run: echo ${{ github.event.issue.title }}
"""
        self.assertTrue(server.workflow_run_has_untrusted_expression(unsafe))


if __name__ == "__main__":
    unittest.main()
