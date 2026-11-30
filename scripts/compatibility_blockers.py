"""Obligation classification and planning, independent of exact qualification."""

CATEGORIES = {
    "implementation": "Missing implementation",
    "evidence": "Missing differential evidence",
    "platform": "Platform dependency",
    "reference_configuration": "Reference configuration dependency",
    "security": "Deliberate security difference",
    "architecture": "Native architectural difference",
    "unsupported": "Unsupported behavior",
}

OBLIGATION_TYPES = {
    "unix_peer": ("implementation", "platform", "evidence"),
    "independent_contexts": ("evidence", "security"),
    "wire": ("reference_configuration", "evidence", "architecture"),
    "lifecycle": ("evidence",),
    "stock_defaults_and_grammar": ("reference_configuration", "architecture", "unsupported"),
    "body_stalls": ("architecture", "evidence"),
    "default_forwarding": ("security", "architecture"),
    "filesystem": ("security", "architecture"),
    "privacy": ("security", "architecture"),
    "protected_fields": ("security",),
    "safety": ("security",),
    "security": ("security",),
    "metadata": ("evidence", "security"),
    "reference_defaults": ("reference_configuration", "evidence"),
    "defaults_and_contexts": ("reference_configuration", "evidence"),
    "commands": ("implementation", "unsupported"),
    "syntax": ("implementation", "unsupported"),
    "volatile": ("implementation", "evidence"),
    "grammar": ("implementation", "evidence"),
    "inet_allowlists": ("security",),
    "auth_subrequest_context": ("security", "architecture"),
    "nested_method_scope": ("architecture",),
    "body_commitment": ("security", "architecture"),
    "transparent_binding": ("security", "unsupported"),
    "bounded_duration": ("architecture",),
    "retry_order": ("architecture", "evidence"),
    "retry_limit": ("architecture",),
    "phase_timing": ("evidence",),
    "revalidation_default": ("architecture", "reference_configuration"),
    "revalidation_metadata": ("security", "architecture"),
    "revalidation_preconditions": ("security", "architecture"),
}


def classify(contract):
    return {
        name: {"description": description, "categories": OBLIGATION_TYPES.get(name, ("evidence",))}
        for name, description in contract["open_obligations"].items()
    }


def migration_view(contracts, dashboard):
    behavior = []
    for ident, outcome in sorted(dashboard["registration_outcomes"].items()):
        if outcome["status"] not in {"qualified", "tested_scope"}:
            continue
        spec = contracts["registrations"].get(ident)
        if not spec:
            continue
        provenance = {key: outcome[key] for key in ("execution_artifact_sha256", "execution_revision")
                      if key in outcome}
        behavior.append({
            "registration": ident,
            "supported_scope": outcome["applicability"],
            "verified_contract_sha256": outcome["contract_sha256"],
            "differences_and_limitations": classify(outcome),
            **provenance,
        })
    view = {"kind": "functional-migration", "evidence_revision": dashboard["revision"],
            "exact_equivalence_authority": False, "registrations": behavior}
    if "retained_runtime" in dashboard:
        view["retained_evidence_revision"] = dashboard["retained_runtime"]
    return view


def targeted_queue(contracts, rows):
    adapters = {f"ngx_http_{name}_module" for name in ("proxy", "fastcgi", "uwsgi", "scgi", "grpc")}
    # Delivery order includes the independent Memcached module even though it
    # starts with source inventory alone.
    priorities = (
        ("Access", lambda row: row["module"] == "ngx_http_access_module",
         ("implementation", "platform", "evidence"), "Exercise Unix ingress and ordered access"),
        ("Memcached", lambda row: row["module"] == "ngx_http_memcached_module",
         ("implementation", "evidence"), "Complete the retrieval adapter and its module contract"),
        ("Cache revalidation", lambda row: row["directive"].endswith("_cache_revalidate"),
         ("reference_configuration", "evidence", "security"), "Share validator and lifecycle fixtures"),
        ("Header visibility", lambda row: row["directive"].endswith(("_hide_header", "_pass_header")),
         ("evidence", "security"), "Extend the existing visibility and authorization fixtures"),
        ("Safe retry", lambda row: row["module"] in adapters and "_next_upstream" in row["directive"],
         ("implementation", "evidence", "security"), "Prove safe retry before downstream commitment"),
        ("Progressive buffering", lambda row: row["module"] in adapters and row["directive"].endswith(
            ("_buffer_size", "_busy_buffers_size", "_temp_file_write_size")),
         ("architecture", "evidence"), "Isolate the event-pipe flush boundary"),
    )
    result = []
    for rank, (label, selected, categories, action) in enumerate(priorities, 1):
        ids = []
        eligible = []
        for row in rows:
            if row["kind"] != "directive" or row["reference"] != "oss" or not selected(row):
                continue
            ident = row["task_id"]
            spec = contracts["registrations"].get(ident)
            if rank in (1, 3, 4) and (not spec or not spec["open_obligations"]):
                continue
            ids.append(ident)
            if spec is None or any(
                set(item["categories"]) & {"implementation", "evidence", "platform", "reference_configuration"}
                for item in classify(spec).values()
            ):
                eligible.append(ident)
        result.append({"rank": rank, "family": label, "categories": categories,
                       "next_proof": action if eligible else None,
                       "registrations": sorted(ids), "eligible_for_further_proof": sorted(eligible)})
    return {"kind": "targeted-proof-queue", "categories": CATEGORIES, "families": result}
