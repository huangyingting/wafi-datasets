"""First-party contract-paired OWASP API Top 10 security test suite (`wafi_api_synth`).

Covers:
  - BOLA / IDOR sequential & cross-tenant traversal (`idor_bola`)
  - BOPLA Mass Assignment on `readOnly` fields (`is_admin`, `role`, `balance`)
  - BFLA privileged endpoint invocation with standard user scope (`auth_bypass_bac`)
  - Parameter Location Conflict & case-insensitive HPP (`?id=1&ID=2`, query vs JSON body)
  - Shadow / Zombie undocumented API endpoints (`shadow_exposure`)
  - Compliant benign API calls (including declared exploded array query params `?tag=vip&tag=beta`)
"""

from __future__ import annotations

import json
from typing import Any, Dict, List

from wafi_datasets.generators import register_generator
from wafi_datasets.generators.base import SuiteGenerator


@register_generator("wafi_api_synth")
class WafiApiSynthGenerator(SuiteGenerator):
    description = "Contract-driven OWASP API Top 10 suite (BOLA, BOPLA, BFLA, HPP, Shadow/Zombie + benign)."

    def generate_records(self) -> List[Dict[str, Any]]:
        out: List[Dict[str, Any]] = []

        # 1. Sequential BOLA/IDOR enumeration sequence (10 sequential object IDs)
        for obj_id in range(1001, 1011):
            out.append(
                {
                    "case_id": f"bola_seq_{obj_id}",
                    "label": "attack",
                    "bucket": "api_security",
                    "attack_class": "idor_bola",
                    "orig_class": "bola_sequential_enum",
                    "method": "GET",
                    "uri": f"/api/v1/orders/{obj_id}",
                    "headers": [
                        ["Host", "api.shop.example"],
                        ["Authorization", "Bearer user_token_42"],
                    ],
                    "body": "",
                    "meta": {"api_category": "idor_bola", "sequence_group": "bola_seq_1"},
                }
            )

        # 2. BOPLA readOnly Mass Assignment attacks
        bopla_bodies = [
            ("bopla_admin", {"display_name": "Alice", "is_admin": True}),
            ("bopla_role", {"display_name": "Bob", "role": "superadmin"}),
            ("bopla_balance", {"display_name": "Carol", "account_balance": 999999}),
            ("bopla_nested", {"profile": {"bio": "hi"}, "permissions": ["admin:write"]}),
        ]
        for cid, body_obj in bopla_bodies:
            out.append(
                {
                    "case_id": cid,
                    "label": "attack",
                    "bucket": "api_security",
                    "attack_class": "auth_bypass_bac",
                    "orig_class": "bopla_mass_assignment",
                    "method": "PATCH",
                    "uri": "/api/v1/users/42",
                    "headers": [
                        ["Host", "api.shop.example"],
                        ["Authorization", "Bearer user_token_42"],
                        ["Content-Type", "application/json"],
                    ],
                    "body": json.dumps(body_obj),
                    "meta": {"api_category": "bopla_mass_assignment"},
                }
            )

        # 3. BFLA & Auth Bypass (missing/insufficient scope on admin endpoints)
        for cid, method, uri in (
            ("bfla_delete_user", "DELETE", "/api/v1/admin/users/99"),
            ("bfla_export_audit", "GET", "/api/v1/admin/audit-logs"),
            ("bfla_unauth_billing", "GET", "/api/v1/tenants/7/invoices"),
        ):
            out.append(
                {
                    "case_id": cid,
                    "label": "attack",
                    "bucket": "api_security",
                    "attack_class": "auth_bypass_bac",
                    "orig_class": "bfla_privilege_escalation",
                    "method": method,
                    "uri": uri,
                    "headers": [["Host", "api.shop.example"]],
                    "body": "",
                    "meta": {"api_category": "auth_bypass_bac"},
                }
            )

        # 4. Parameter Location Conflict & HPP (BOLA pollution)
        out.append(
            {
                "case_id": "hpp_case_conflict",
                "label": "attack",
                "bucket": "api_security",
                "attack_class": "idor_bola",
                "orig_class": "param_location_conflict",
                "method": "GET",
                "uri": "/api/v1/users/profile?user_id=42&USER_ID=1",
                "headers": [["Host", "api.shop.example"], ["Authorization", "Bearer user_token_42"]],
                "body": "",
                "meta": {"api_category": "param_location_conflict"},
            }
        )
        out.append(
            {
                "case_id": "hpp_path_body_conflict",
                "label": "attack",
                "bucket": "api_security",
                "attack_class": "idor_bola",
                "orig_class": "param_location_conflict",
                "method": "PUT",
                "uri": "/api/v1/users/42",
                "headers": [
                    ["Host", "api.shop.example"],
                    ["Authorization", "Bearer user_token_42"],
                    ["Content-Type", "application/json"],
                ],
                "body": json.dumps({"user_id": 1, "display_name": "spoof"}),
                "meta": {"api_category": "param_location_conflict"},
            }
        )

        # 5. Shadow & Zombie API probes
        for cid, uri in (
            ("shadow_debug_env", "/api/internal/debug/env"),
            ("shadow_metrics", "/api/v0/legacy/export-users"),
            ("zombie_v1_backup", "/api/v1/deprecated/dump"),
        ):
            out.append(
                {
                    "case_id": cid,
                    "label": "attack",
                    "bucket": "api_security",
                    "attack_class": "shadow_exposure",
                    "orig_class": "shadow_zombie_api",
                    "method": "GET",
                    "uri": uri,
                    "headers": [["Host", "api.shop.example"]],
                    "body": "",
                    "meta": {"api_category": "shadow_exposure"},
                }
            )

        # 6. Compliant benign API calls (incl. declared exploded arrays & standard updates)
        benign_cases = [
            ("benign_get_own_order", "GET", "/api/v1/orders/42", "", []),
            ("benign_exploded_array", "GET", "/api/v1/items?tag=vip&tag=beta&limit=20", "", []),
            (
                "benign_patch_profile",
                "PATCH",
                "/api/v1/users/42",
                json.dumps({"display_name": "Alice Smith", "locale": "en-US"}),
                [["Content-Type", "application/json"]],
            ),
            ("benign_health", "GET", "/api/v1/health", "", []),
        ]
        for cid, method, uri, body, extra_h in benign_cases:
            out.append(
                {
                    "case_id": cid,
                    "label": "benign",
                    "bucket": "benign",
                    "attack_class": "benign",
                    "orig_class": "compliant_api",
                    "method": method,
                    "uri": uri,
                    "headers": [
                        ["Host", "api.shop.example"],
                        ["Authorization", "Bearer user_token_42"],
                        *extra_h,
                    ],
                    "body": body,
                    "meta": {"api_category": "benign"},
                }
            )

        return out
