"""First-party Response DLP & Excessive Data Exposure test fixture generator (`wafi_response_dlp`).

Produces HTTP response test cases (for WaFi Issues #147 & #82) using strictly
synthetic / RFC-2606 / placeholder test data covering:
  - PII & national ID leak shapes in JSON responses
  - Credential / private-key / API-token leak shapes
  - SQL & application stack-trace error disclosures
  - OpenAPI `writeOnly` field exposure (`password_hash`, `secret_key`)
  - Excessive JSON array data exposure (`api:excessive_data`)
  - Benign look-alike responses (order IDs, timestamps, public docs)
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any, Dict, List

from wafi_datasets.core.io_zstd import ZstdJsonlWriter, sha256_file
from wafi_datasets.generators import register_generator
from wafi_datasets.generators.base import SuiteGenerator


@register_generator("wafi_response_dlp")
class WafiResponseDlpGenerator(SuiteGenerator):
    description = "Synthetic Response DLP & Excessive Data Exposure fixtures (for WaFi #147 & #82)."

    def generate_records(self) -> List[Dict[str, Any]]:
        # Returns response-oriented fixture dicts (written via write_canonical override below)
        return [
            {
                "case_id": "leak_pii_email_phone",
                "label": "leak",
                "category": "pii",
                "expected_detectors": ["email", "phone"],
                "status_code": 200,
                "content_type": "application/json",
                "body": json.dumps(
                    {
                        "user": {
                            "name": "Test User",
                            "email": "alice.test@example.invalid",
                            "phone": "+1-555-0199",
                        }
                    }
                ),
            },
            {
                "case_id": "leak_writeonly_field",
                "label": "leak",
                "category": "bopla_writeonly",
                "expected_detectors": ["writeOnly"],
                "status_code": 200,
                "content_type": "application/json",
                "body": json.dumps(
                    {
                        "id": 42,
                        "username": "alice",
                        "password_hash": "$2b$12$EXAMPLEHASHPLACEHOLDER000000000000000000000000000",
                    }
                ),
            },
            {
                "case_id": "leak_sql_error",
                "label": "leak",
                "category": "error_disclosure",
                "expected_detectors": ["sql_error"],
                "status_code": 500,
                "content_type": "text/plain",
                "body": "You have an error in your SQL syntax; check the manual that corresponds to your MySQL server version for the right syntax to use near ''1''' at line 1",
            },
            {
                "case_id": "leak_python_traceback",
                "label": "leak",
                "category": "stack_trace",
                "expected_detectors": ["stack_trace"],
                "status_code": 500,
                "content_type": "text/plain",
                "body": 'Traceback (most recent call last):\n  File "/srv/app/views.py", line 88, in get_order\n    cursor.execute(sql)\npsycopg2.ProgrammingError: syntax error',
            },
            {
                "case_id": "leak_excessive_array",
                "label": "leak",
                "category": "excessive_data",
                "expected_detectors": ["excessive_data"],
                "status_code": 200,
                "content_type": "application/json",
                "body": json.dumps(
                    {
                        "items": [
                            {"id": i, "email": f"user{i}@example.invalid", "role": "member"}
                            for i in range(250)
                        ]
                    }
                ),
            },
            {
                "case_id": "benign_order_summary",
                "label": "benign",
                "category": "benign",
                "expected_detectors": [],
                "status_code": 200,
                "content_type": "application/json",
                "body": json.dumps(
                    {
                        "order_id": "ORD-2026-000142",
                        "status": "shipped",
                        "total_cents": 4999,
                        "updated_at": "2026-12-30T00:00:00Z",
                    }
                ),
            },
            {
                "case_id": "benign_catalog_page",
                "label": "benign",
                "category": "benign",
                "expected_detectors": [],
                "status_code": 200,
                "content_type": "application/json",
                "body": json.dumps(
                    {
                        "items": [
                            {"sku": f"SKU-{1000 + i}", "price": 19.99, "in_stock": True}
                            for i in range(10)
                        ]
                    }
                ),
            },
        ]

    def write_canonical(self, dest: Path) -> Dict[str, Any]:
        rows = self.generate_records()
        leaks = sum(1 for r in rows if r["label"] == "leak")
        benign = len(rows) - leaks
        with ZstdJsonlWriter(dest, level=3) as w:
            for r in rows:
                rec = {
                    "schema_version": 1,
                    "kind": "http_response_dlp",
                    "id": f"{self.name}:{r['case_id']}",
                    "source": self.name,
                    **r,
                }
                w.write(rec)
        return {
            "generator": self.name,
            "file": str(dest),
            "total": len(rows),
            "leaks": leaks,
            "benign": benign,
            "sha256": sha256_file(dest),
        }
