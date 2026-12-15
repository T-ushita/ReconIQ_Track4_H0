import os
import unittest
from unittest import mock

os.environ.setdefault("AWS_ACCESS_KEY_ID", "test")
os.environ.setdefault("AWS_SECRET_ACCESS_KEY", "test")

from fastapi.testclient import TestClient
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

from backend import pipeline
from backend.agents.form_fuzzer_agent import fuzz_forms
from backend.api import main
from backend.services import database, scan_session
from backend.services.model_router import RouterResult


def fake_upload_report(session_id, report):
    if not isinstance(report, str):
        raise TypeError("Expected report content as text")
    return f"reports/{session_id}.md"


class BootSmokeTest(unittest.TestCase):
    def setUp(self):
        self.engine = create_engine(
            "sqlite://",
            connect_args={"check_same_thread": False},
            poolclass=StaticPool,
        )
        database._engine = self.engine
        database._session_factory = sessionmaker(bind=self.engine)
        scan_session.metadata.create_all(self.engine)

        self.patches = [
            mock.patch.object(main, "init_monitored_table"),
            mock.patch.object(
                pipeline,
                "crawl_url",
                return_value={
                    "url": "https://example.com",
                    "links": [],
                    "forms": [],
                    "scripts": [],
                    "error": None,
                },
            ),
            mock.patch.object(
                pipeline,
                "run_recon",
                return_value=(
                    {"tech_stack": ["Example"], "severity_hints": {}},
                    [],
                    RouterResult(content="{}", model_used="fake"),
                ),
            ),
            mock.patch.object(
                pipeline,
                "detect_vulnerabilities",
                return_value=(
                    {"vulnerabilities": []},
                    [],
                    RouterResult(content="{}", model_used="fake"),
                ),
            ),
            mock.patch.object(
                pipeline,
                "verify_vulnerabilities",
                return_value=(
                    {"verifications": []},
                    RouterResult(content="{}", model_used="fake"),
                ),
            ),
            mock.patch.object(
                pipeline,
                "generate_report",
                return_value=(
                    "# Fake scan report",
                    RouterResult(content="{}", model_used="fake"),
                ),
            ),
            mock.patch.object(
                pipeline,
                "upload_report",
                side_effect=fake_upload_report,
            ),
        ]
        for patcher in self.patches:
            patcher.start()

        pipeline._last_scan_time = 0
        pipeline._session_scan_times.clear()
        self.client = TestClient(main.app)
        self.client.__enter__()

    def tearDown(self):
        self.client.__exit__(None, None, None)
        for patcher in reversed(self.patches):
            patcher.stop()
        database._session_factory = None
        database._engine = None
        self.engine.dispose()

    def test_api_health_and_fake_scan_persist_completed_session(self):
        health = self.client.get("/health")
        self.assertEqual(health.status_code, 200)
        self.assertEqual(health.json(), {"status": "healthy"})

        response = self.client.post(
            "/api/v1/scans",
            json={
                "url": "https://example.com",
                "enable_form_fuzzing": False,
            },
        )
        self.assertEqual(response.status_code, 200)
        session_id = response.json()["session_id"]

        session = scan_session.get_session(session_id)
        self.assertIsNotNone(session)
        self.assertEqual(session.status, scan_session.SessionStatus.COMPLETED)
        self.assertTrue(session.completed_at)
        self.assertEqual(session.error_message, "")

    def test_form_fuzzing_stays_disabled_even_if_client_claims_authorization(self):
        crawl_data = {
            "url": "https://example.com",
            "forms": [{"action": "https://example.com/form", "method": "POST"}],
        }
        result = fuzz_forms(crawl_data, authorized=True)

        self.assertFalse(result["authorized"])
        self.assertEqual(result["forms_tested"], 0)
        self.assertIn("target-scoped authorization", result["errors"][0])


if __name__ == "__main__":
    unittest.main()
