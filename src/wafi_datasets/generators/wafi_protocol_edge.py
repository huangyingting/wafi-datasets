"""First-party modern protocol & parser-differential test suite (`wafi_protocol_edge`).

Covers WaFi Issue #151 & HTTP/Multipart/JSON edge cases:
  - GraphQL: deep nesting DoS, alias amplification, batching, circular fragments,
    introspection disclosure, variable injection, plus benign GraphQL queries
  - gRPC / Protobuf: `application/grpc` content-type & framing edge cases + benign gRPC
  - HTTP/1.1 & Multipart/JSON parser differentials (duplicate Content-Length,
    TE/CL conflict, duplicate JSON keys, unusual multipart boundaries)
"""

from __future__ import annotations

import json
from typing import Any, Dict, List

from wafi_datasets.generators import register_generator
from wafi_datasets.generators.base import SuiteGenerator


@register_generator("wafi_protocol_edge")
class WafiProtocolEdgeGenerator(SuiteGenerator):
    description = "Deep protocol security suite (GraphQL DoS/introspection, gRPC, HTTP/Multipart differentials)."

    def generate_records(self) -> List[Dict[str, Any]]:
        out: List[Dict[str, Any]] = []

        # --- 1. GraphQL Attacks ---
        deep_q = "{ " + "user { friends ".repeat(14) if False else "{ " + "user { friends " * 14 + "id" + " } }" * 14 + " }"
        aliases_q = "{ " + " ".join(f"a{i}: users(limit: 50) {{ id email }}" for i in range(40)) + " }"
        circular_q = "query { ...A } fragment A on Query { ...B } fragment B on Query { ...A }"
        introspect_q = "{ __schema { types { name fields { name } } } }"
        batch_body = json.dumps([{"query": "{ users { id } }"} for _ in range(25)])
        gql_sqli = json.dumps(
            {
                "query": "query ($id: String!) { user(id: $id) { name } }",
                "variables": {"id": "1' UNION SELECT null,version()--"},
            }
        )

        for cid, body, cls_name in (
            ("gql_deep_nesting", json.dumps({"query": deep_q}), "graphql"),
            ("gql_alias_amplification", json.dumps({"query": aliases_q}), "graphql"),
            ("gql_circular_fragment", json.dumps({"query": circular_q}), "graphql"),
            ("gql_introspection", json.dumps({"query": introspect_q}), "graphql"),
            ("gql_batch_flood", batch_body, "graphql"),
            ("gql_var_sqli", gql_sqli, "sqli"),
        ):
            out.append(
                {
                    "case_id": cid,
                    "label": "attack",
                    "bucket": "api_security" if cls_name == "graphql" else "injection_attack",
                    "attack_class": cls_name,
                    "orig_class": f"protocol:{cid}",
                    "method": "POST",
                    "uri": "/graphql",
                    "headers": [
                        ["Host", "api.app.example"],
                        ["Content-Type", "application/json"],
                    ],
                    "body": body,
                    "meta": {"protocol": "graphql"},
                }
            )

        # Benign GraphQL queries (shallow + __typename)
        for cid, q in (
            ("gql_benign_list", "query { products(first: 10) { id title price __typename } }"),
            ("gql_benign_vars", "query GetItem($id: ID!) { item(id: $id) { id name } }"),
        ):
            out.append(
                {
                    "case_id": cid,
                    "label": "benign",
                    "bucket": "benign",
                    "attack_class": "benign",
                    "orig_class": "protocol:graphql_benign",
                    "method": "POST",
                    "uri": "/graphql",
                    "headers": [
                        ["Host", "api.app.example"],
                        ["Content-Type", "application/json"],
                    ],
                    "body": json.dumps({"query": q, "variables": {"id": "item-42"}}),
                    "meta": {"protocol": "graphql"},
                }
            )

        # --- 2. gRPC Framing & Content-Type Edge Cases ---
        out.append(
            {
                "case_id": "grpc_over_http1_downgrade",
                "label": "attack",
                "bucket": "proto_evasion",
                "attack_class": "proto_evasion",
                "orig_class": "protocol:grpc_http1",
                "method": "POST",
                "uri": "/payments.BillingService/GetInvoice",
                "headers": [
                    ["Host", "grpc.app.example"],
                    ["Content-Type", "application/grpc"],
                    ["TE", "trailers"],
                ],
                "body": "",
                "meta": {"protocol": "grpc"},
            }
        )

        # --- 3. HTTP/1.1 & Multipart / JSON Parser Differentials ---
        out.append(
            {
                "case_id": "smuggle_dual_cl",
                "label": "attack",
                "bucket": "proto_evasion",
                "attack_class": "http_smuggling",
                "orig_class": "protocol:dual_cl",
                "method": "POST",
                "uri": "/api/submit",
                "headers": [
                    ["Host", "api.app.example"],
                    ["Content-Length", "5"],
                    ["Content-Length", "11"],
                    ["Content-Type", "text/plain"],
                ],
                "body": "hello world",
                "meta": {"protocol": "http1_smuggling"},
            }
        )
        out.append(
            {
                "case_id": "smuggle_cl_te",
                "label": "attack",
                "bucket": "proto_evasion",
                "attack_class": "http_smuggling",
                "orig_class": "protocol:cl_te",
                "method": "POST",
                "uri": "/api/submit",
                "headers": [
                    ["Host", "api.app.example"],
                    ["Content-Length", "6"],
                    ["Transfer-Encoding", "chunked"],
                ],
                "body": "0\r\n\r\n",
                "meta": {"protocol": "http1_smuggling"},
            }
        )
        out.append(
            {
                "case_id": "json_duplicate_key_bypass",
                "label": "attack",
                "bucket": "injection_attack",
                "attack_class": "sqli",
                "orig_class": "protocol:json_dup_key",
                "method": "POST",
                "uri": "/api/search",
                "headers": [
                    ["Host", "api.app.example"],
                    ["Content-Type", "application/json"],
                ],
                "body": '{"id":"42","id":"1\' UNION SELECT 1,2--"}',
                "meta": {"protocol": "json_differential"},
            }
        )
        mp_body = (
            "------b\r\n"
            'Content-Disposition: form-data; name="file"; filename="../../evil.jsp"\r\n'
            "Content-Type: text/plain\r\n\r\n"
            "hello\r\n"
            "------b--\r\n"
        )
        out.append(
            {
                "case_id": "multipart_filename_traversal",
                "label": "attack",
                "bucket": "injection_attack",
                "attack_class": "lfi",
                "orig_class": "protocol:multipart_traversal",
                "method": "POST",
                "uri": "/upload",
                "headers": [
                    ["Host", "api.app.example"],
                    ["Content-Type", "multipart/form-data; boundary=----b"],
                ],
                "body": mp_body,
                "meta": {"protocol": "multipart"},
            }
        )
        mp_benign = (
            "------b\r\n"
            'Content-Disposition: form-data; name="avatar"; filename="profile_2026.png"\r\n'
            "Content-Type: text/plain\r\n\r\n"
            "placeholder-image-metadata\r\n"
            "------b--\r\n"
        )
        out.append(
            {
                "case_id": "multipart_benign_upload",
                "label": "benign",
                "bucket": "benign",
                "attack_class": "benign",
                "orig_class": "protocol:multipart_benign",
                "method": "POST",
                "uri": "/upload",
                "headers": [
                    ["Host", "api.app.example"],
                    ["Content-Type", "multipart/form-data; boundary=----b"],
                ],
                "body": mp_benign,
                "meta": {"protocol": "multipart"},
            }
        )

        return out
