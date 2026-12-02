import argparse
import hashlib
import json
import sys
from pathlib import Path

from .ledger import (append, canonical, compare_checkpoints, compare_verified_histories, exclusive_write, initialize,
                     load_private, load_public, make_checkpoint, public_id, read_checkpoint,
                     record_hash, verify, ZERO)
from .probe import changes, compare, observe
from .evidence import audit, load_trust
from .timeline import OBSERVATION_STATUSES, render_timeline, timeline


def main(argv=None):
    parser = argparse.ArgumentParser(description="Signed, locally verifiable TLS observation histories")
    sub = parser.add_subparsers(dest="command", required=True)
    from .showcase import arguments as showcase_arguments
    showcase_arguments(sub.add_parser("showcase", help="generate an interactive offline product sample"))
    verification_set = sub.add_parser("verify-set",help="Independently verify1..8 explicit retained history views and optional trusted checkpoints; failed counts remain unknown, no cross-view consistency claim")
    verification_set.add_argument("manifest",type=Path)
    verification_set.add_argument("--html",action="store_true")
    comparison_set = sub.add_parser("compare-set",help="Authenticate2..8explicit retained views once and compare all same-key chain prefixes/forks; failed views remain unknown")
    comparison_set.add_argument("manifest",type=Path)
    comparison_set.add_argument("--html",action="store_true")
    init = sub.add_parser("init", help="create a new local witness, refusing existing directories")
    init.add_argument("directory", type=Path)
    probe = sub.add_parser("observe", help="perform one verified TLS handshake and append its observation")
    probe.add_argument("directory", type=Path)
    probe.add_argument("host")
    probe.add_argument("--port", type=int, default=443)
    probe.add_argument("--connect-ip")
    probe.add_argument("--ca-file")
    probe.add_argument("--vantage", default="local")
    probe.add_argument("--timeout", type=float, default=5,
                       help="total DNS/TCP/TLS network budget in seconds (0 < value <= 60)")
    policy_picker=sub.add_parser("policy-picker",help="Choose1..16 explicit normalized endpoint/vantage groups from fully validated unsigned intent; no collection")
    policy_picker.add_argument("input",type=Path)
    policy_selection=sub.add_parser("select-policy",help="Export1..16 explicitly supplied endpoint/vantage groups from a fully validated unsigned policy; no collection")
    policy_selection.add_argument("input",type=Path)
    policy_selection.add_argument("--endpoint",nargs=3,action="append",required=True,metavar=("HOST","PORT","VANTAGE"))
    policy_selection.add_argument("--html",action="store_true")
    policy_union=sub.add_parser("combine-policies",help="Combine explicit unsigned collection intent, coalescing identical normalized endpoint/vantage rows; no network")
    policy_union.add_argument("left",type=Path)
    policy_union.add_argument("right",type=Path)
    policy_union.add_argument("--html",action="store_true")
    policy_comparison=sub.add_parser("compare-policies",help="Compare normalized unsigned collection intent without a witness, key or network")
    policy_comparison.add_argument("left",type=Path)
    policy_comparison.add_argument("right",type=Path)
    policy_comparison.add_argument("--html",action="store_true")
    collection = sub.add_parser("observe-policy", help="Collect each explicit endpoint/vantage once, sequentially, retaining signed failures; at most16 rows")
    collection.add_argument("directory", type=Path)
    collection.add_argument("--html",action="store_true",help="Read-only normalized collection cards; requires --preview and never contacts endpoints")
    collection.add_argument("--preview",action="store_true",help="Normalize/validate policy and current public-key history without private-key access,network or append")
    collection.add_argument("--expected", type=Path, required=True)
    collection.add_argument("--connect-ip", help="Optional explicit connection address applied to every selected endpoint")
    collection.add_argument("--ca-file")
    collection.add_argument("--timeout", type=float, default=5, help="Per-endpoint network budget in seconds,0<value<=60; no whole-command deadline")
    for command in ("verify", "report", "timeline", "certificate-chain", "certificate-info", "certificate-batch", "policy-from-samples", "history-prefix", "compare-certificates", "certificate-picker", "failures", "failure-details"):
        check = sub.add_parser(command)
        check.add_argument("ledger", type=Path)
        check.add_argument("--public-key", type=Path, required=True, help="independently trusted witness public key")
        check.add_argument("--checkpoint", type=Path)
        if command == "failure-details":
            check.add_argument("--host", required=True, help="Exact signed host, no normalization")
            check.add_argument("--port", type=int, required=True)
            check.add_argument("--vantage", required=True, help="Exact signed vantage label")
            check.add_argument("--limit", type=int, default=50, help="Newest1..1000 current-streak samples; complete history/group still inspected")
            check.add_argument("--html", action="store_true")
        if command == "compare-certificates":
            check.add_argument("--left-sequence",type=int)
            check.add_argument("--right-sequence",type=int)
            check.add_argument("--selection",type=Path,help="Captured exact signed-history identity and explicit left/right sequences")
            check.add_argument("--html",action="store_true")
        if command == "certificate-picker":
            check.add_argument("--after-sequence",type=int,default=0)
            check.add_argument("--limit",type=int,default=50)
            check.add_argument("--selection",type=Path,help="Carry explicit choices across pages of this exact signed history")
            check.add_argument("--json",action="store_true")
        if command == "history-prefix":
            check.add_argument("--count", type=int, required=True)
            output = check.add_mutually_exclusive_group()
            output.add_argument("--jsonl", action="store_true", help="Explicit private full signed observations/captured certificates, not signing keys")
            output.add_argument("--html", action="store_true")
        if command == "policy-from-samples":
            check.add_argument("--sequence", type=int, action="append", required=True)
            check.add_argument("--html", action="store_true")
        if command == "certificate-batch":
            check.add_argument("--sequence",type=int,action="append",required=True)
            check.add_argument("--index",type=int,default=1)
            check.add_argument("--html",action="store_true")
        if command == "certificate-info":
            check.add_argument("--sequence", type=int, required=True)
            check.add_argument("--index", type=int, default=1, help="One-based captured certificate index, leaf first")
        if command == "certificate-chain":
            check.add_argument("--sequence", type=int, required=True)
            check.add_argument("--json", action="store_true", help="Include captured-chain metadata/scope; default emits public PEM certificates only")
        if command == "timeline":
            clock = check.add_mutually_exclusive_group()
            clock.add_argument("--at-observed-time", action="store_true")
            clock.add_argument("--validity-at", help="Use one explicit timezone-aware instant for certificate validity windows")
            output = check.add_mutually_exclusive_group()
            output.add_argument("--json", action="store_true", help="emit structured timeline data")
            output.add_argument("--html", action="store_true", help="emit a static local review, excluding signing keys/certificate bodies")
            output.add_argument("--csv", action="store_true", help="CSV page with literal-safe text and repeated page metadata; empty page has headers only, use JSON for full cursor/scope")
            check.add_argument("--max-rows", type=int, default=200, help="HTML display budget, latest 1..1000 selected samples")
            check.add_argument("--host", help="exact endpoint hostname")
            check.add_argument("--port", type=int)
            check.add_argument("--vantage", help="exact observer vantage label")
            check.add_argument("--since", help="inclusive observer timestamp with timezone")
            check.add_argument("--until", help="inclusive observer timestamp with timezone")
            check.add_argument("--status", choices=OBSERVATION_STATUSES, help="Match signed observation status before pagination")
            check.add_argument("--changes-only", action="store_true", help="omit unchanged samples while retaining full-history change context")
            check.add_argument("--if-head", help="Require the exact verified history head from a prior timeline page")
            check.add_argument("--after-sequence", type=int, default=0, help="return matching samples strictly after this signed sequence")
            check.add_argument("--limit", type=int, help="return at most 1..1000 matching samples; full history is still verified")
    sampling = sub.add_parser("continuity", help="Report observer-clock sampling gaps, stale samples and clock reversals")
    sampling.add_argument("ledger", type=Path)
    sampling.add_argument("--html", action="store_true", help="Offline observer-clock gap review; failure exit status preserved")
    sampling.add_argument("--public-key", type=Path, required=True)
    sampling.add_argument("--checkpoint", type=Path)
    sampling.add_argument("--as-of", required=True, help="Explicit timezone-aware comparison time")
    sampling.add_argument("--max-gap-seconds", type=float, default=86400)
    coverage = sub.add_parser("coverage", help="Compare signed observations with an explicit expected endpoint/vantage manifest")
    coverage.add_argument("ledger", type=Path)
    coverage.add_argument("--policy-picker", action="store_true", help="Explicit offline policy choices from reported expected groups, no collection; attention exit status retained")
    coverage.add_argument("--html", action="store_true", help="Offline explicit-policy coverage review; missing groups remain attention")
    coverage.add_argument("--public-key", type=Path, required=True)
    coverage.add_argument("--checkpoint", type=Path)
    coverage.add_argument("--expected", type=Path, required=True, help="JSON array of host/port/vantage objects; no network calls")
    coverage.add_argument("--expected-sha256", help="Require the exact byte digest of a separately retained expected manifest")
    coverage.add_argument("--after-sequence", type=int, default=0, help="Evaluate collection strictly after this signed sequence; full history still authenticated")
    coverage.add_argument("--attention-only", action="store_true", help="Omit expected groups whose latest sample is verified, keeping checked/omitted counts and unexpected groups")
    coverage.add_argument("--exact", action="store_true", help="Also require no endpoint/vantage groups outside the explicit expected manifest")
    inventory = sub.add_parser("endpoints", help="Inventory signed endpoint/vantage collection and latest status")
    inventory.add_argument("ledger", type=Path)
    inventory.add_argument("--public-key", type=Path, required=True)
    inventory.add_argument("--checkpoint", type=Path)
    inventory.add_argument("--host", help="Exact signed hostname, no normalization")
    inventory.add_argument("--vantage", help="Exact signed vantage label")
    inventory.add_argument("--failed-only", action="store_true", help="Only groups whose latest signed sequence reports failure")
    inventory.add_argument("--html", action="store_true", help="Read-only offline inventory cards; incompatible with --policy")
    inventory.add_argument("--policy", action="store_true", help="Export unsigned endpoint/vantage policy candidate from observed groups; review intent before using with coverage/observe-policy")
    reuse = sub.add_parser("fingerprint-reuse", help="Inspect shared latest certificate/key fingerprints across distinct endpoints")
    reuse.add_argument("ledger", type=Path)
    reuse.add_argument("--html",action="store_true",help="Captured fingerprint sharing only; no attack or ownership verdict")
    reuse.add_argument("--public-key", type=Path, required=True)
    reuse.add_argument("--checkpoint", type=Path)
    expiration = sub.add_parser("expiry", help="Inspect latest signed-sequence certificate expiry horizons without network access")
    expiration.add_argument("ledger", type=Path)
    expiration.add_argument("--html",action="store_true",help="Captured expiry and observer-clock cards; attention exit retained")
    expiration.add_argument("--public-key", type=Path, required=True)
    expiration.add_argument("--checkpoint", type=Path)
    expiration.add_argument("--as-of", required=True)
    expiration.add_argument("--within-days", type=float, default=30)
    expiration.add_argument("--max-age-seconds", type=float, default=86400)
    expiration.add_argument("--attention-only", action="store_true", help="Omit healthy expiry rows after full verification, retaining checked/omitted counts and overall attention status")
    views = sub.add_parser("vantages", help="Compare latest signed-sequence views across recorded vantage labels")
    views.add_argument("ledger", type=Path)
    views.add_argument("--html", action="store_true", help="Content-minimized offline label comparisons; incomplete remains nonzero")
    views.add_argument("--public-key", type=Path, required=True)
    views.add_argument("--checkpoint", type=Path)
    views.add_argument("--max-pairs", type=int, default=1000, help="Global pair-comparison budget, 1..10000")
    evidence = sub.add_parser("audit", help="verify signatures and independently audit captured certificates offline")
    evidence.add_argument("ledger", type=Path)
    evidence.add_argument("--html",action="store_true",help="Captured independent audit metadata; omit certificate bodies and private diagnostics")
    evidence.add_argument("--public-key", type=Path, required=True)
    evidence.add_argument("--checkpoint", type=Path)
    evidence.add_argument("--ca-file", type=Path, required=True, help="independently trusted PEM CA bundle, never taken from the ledger")
    evidence.add_argument("--at-observed-time", action="store_true", help="use the signed observer-asserted time instead of current time")
    checkpoint = sub.add_parser("checkpoint", help="sign current head; keep a copy outside the witness directory")
    checkpoint.add_argument("directory", type=Path)
    checkpoint.add_argument("output", type=Path)
    inspect_checkpoint = sub.add_parser("inspect-checkpoint", help="Authenticate one checkpoint claim before choosing retention or history verification")
    inspect_checkpoint.add_argument("checkpoint", type=Path)
    inspect_checkpoint.add_argument("--html", action="store_true", help="Offline signature-checked checkpoint cards")
    inspect_checkpoint.add_argument("--public-key", type=Path, required=True)
    comparison = sub.add_parser("compare", help="compare two histories after verifying each witness signature")
    comparison.add_argument("left", type=Path)
    comparison.add_argument("right", type=Path)
    comparison.add_argument("--left-key", type=Path, required=True)
    comparison.add_argument("--right-key", type=Path, required=True)
    comparison.add_argument("--left-checkpoint", type=Path)
    comparison.add_argument("--right-checkpoint", type=Path)
    anchors = sub.add_parser("compare-checkpoints", help="verify and compare two signed checkpoint claims")
    anchors.add_argument("--html",action="store_true",help="Detached authenticated pair metadata; no history ancestry/freshness proof")
    anchors.add_argument("left", type=Path)
    anchors.add_argument("right", type=Path)
    anchors.add_argument("--left-key", type=Path, required=True)
    anchors.add_argument("--right-key", type=Path, required=True)
    retain = sub.add_parser("retain-checkpoint", help="keep an authenticated checkpoint in an independent local directory")
    retain.add_argument("checkpoint", type=Path)
    retain.add_argument("--store", type=Path, required=True)
    retain.add_argument("--public-key", type=Path, required=True)
    retained = sub.add_parser("check-retained", help="check a signed history against every independently retained checkpoint")
    retained.add_argument("ledger", type=Path)
    retained.add_argument("--html", action="store_true", help="Offline checked relations; mismatches retain failure exit status")
    retained.add_argument("--store", type=Path, action="append", required=True, help="Retained checkpoint store; repeat to check all selected stores against one history snapshot")
    retained.add_argument("--public-key", type=Path, required=True)
    inventory = sub.add_parser("list-retained", help="Inspect pinned signed checkpoint claims without an observation history")
    inventory.add_argument("--html", action="store_true", help="Offline authenticated claims; history/freshness remain unchecked")
    inventory.add_argument("--store", type=Path, required=True)
    inventory.add_argument("--public-key", type=Path, required=True)
    stores = sub.add_parser("compare-retained", help="Compare two authenticated retained checkpoint stores without copying or merging")
    stores.add_argument("--html",action="store_true",help="Authenticated claim-set cards only; no ancestry, copying or merging")
    stores.add_argument("left", type=Path)
    stores.add_argument("right", type=Path)
    stores.add_argument("--public-key", type=Path, required=True)
    combine=sub.add_parser("combine-bundles",help="Authenticate two detached bundles and combine distinct signed claims without dropping conflicts")
    combine.add_argument("left",type=Path)
    combine.add_argument("right",type=Path)
    combine.add_argument("--public-key",type=Path,required=True)
    combine.add_argument("--html",action="store_true")
    selection=sub.add_parser("select-bundle",help="Authenticate all detached claims and export explicit signed record counts, keeping same-count conflicts")
    selection.add_argument("input",type=Path)
    selection.add_argument("--public-key",type=Path,required=True)
    selection.add_argument("--count",type=int,action="append",required=True)
    selection.add_argument("--html",action="store_true",help="Includes original selected signed claims and native bundle download; no store or history reads")
    extraction=sub.add_parser("extract-checkpoint",help="Authenticate every bundle claim and export one explicit original signed checkpoint; no retention/history operation")
    extraction.add_argument("input",type=Path)
    extraction.add_argument("--public-key",type=Path,required=True)
    extraction.add_argument("--count",type=int,required=True)
    extraction.add_argument("--head",help="Exact signed head required when count is ambiguous; unequal counts never prove ancestry")
    bundle_comparison=sub.add_parser("compare-bundles",help="Authenticate and compare two detached claim sets without importing them or reading histories")
    bundle_comparison.add_argument("left",type=Path)
    bundle_comparison.add_argument("right",type=Path)
    bundle_comparison.add_argument("--public-key",type=Path,required=True)
    bundle_comparison.add_argument("--html",action="store_true")
    bundle_picker=sub.add_parser("bundle-picker",help="Authenticate all supplied claims and prepare an offline signed-count picker; embeds full original signatures, preserving all conflicts at selected counts")
    bundle_picker.add_argument("input",type=Path)
    bundle_picker.add_argument("--public-key",type=Path,required=True)
    bundle_picker.add_argument("--choices",type=Path,help="Resume explicit signed counts only on the same fully authenticated complete bundle/key")
    bundle_inspection=sub.add_parser("inspect-bundle",help="Authenticate detached bundle claims without a destination or history; no completeness/ancestry guarantee")
    bundle_inspection.add_argument("input",type=Path)
    bundle_inspection.add_argument("--public-key",type=Path,required=True)
    bundle_inspection.add_argument("--html",action="store_true",help="Captured authenticated claim metadata only")
    for name in ("export-retained", "import-retained"):
        bundle = sub.add_parser(name, help="Transfer signed retained claims; independently supplied key required, no custody/freshness guarantee")
        bundle.add_argument("--store", type=Path, required=True)
        bundle.add_argument("--public-key", type=Path, required=True)
        if name == "export-retained":
            bundle.add_argument("--count",type=int,action="append",help="Export explicit retained record counts; repeat for several, includes every conflicting head at each count. Omitted counts do not imply absence; unsigned bundles never prove store completeness.")
        if name == "import-retained":
            bundle.add_argument("input", type=Path, help="Checkpoint bundle; all signatures checked before per-file publication")
            bundle.add_argument("--html",action="store_true",help="Read-only transfer preview cards; requires --preview")
            bundle.add_argument("--preview", action="store_true", help="Authenticate and report proposed claim counts/conflicts without publishing claims")
    for command in ("recovery-preview", "recovery-apply"):
        recovery = sub.add_parser(command, help="explicit checkpoint-constrained recovery of an interrupted final append")
        recovery.add_argument("ledger", type=Path)
        recovery.add_argument("--public-key", type=Path, required=True, help="independently trusted witness public key")
        recovery.add_argument("--store", type=Path, action="append", required=True,
                              help="selected retained checkpoint store; repeat to check all selected stores")
        if command == "recovery-preview":
            recovery.add_argument("--html", action="store_true", help="Read-only metadata cards; downloaded JSON is not an apply plan")
        if command == "recovery-apply":
            recovery.add_argument("--plan", type=Path, required=True, help="previously reviewed recovery-preview JSON")
            recovery.add_argument("--evidence", type=Path, required=True, help="separate directory for exclusive original-byte evidence")
    sub.add_parser("demo", help="loopback-only certificate rotation and tamper detection demonstration")
    args = parser.parse_args(argv)
    if args.command == "showcase":
        from .showcase import generate
        return generate(args)
    try:
        code = 0
        if args.command == "init":
            result = initialize(args.directory)
        elif args.command == "observe":
            key = load_private(args.directory / "witness.key")
            observation = observe(args.host, args.port, connect_ip=args.connect_ip,
                                  cafile=args.ca_file, vantage=args.vantage, timeout=args.timeout)
            record = append(args.directory / "observations.jsonl", key, observation)
            result = {"sequence": record["body"]["sequence"], "observation": observation}
            code = 0 if observation["status"] == "verified" else 2
        elif args.command == "policy-picker":
            from .policy_picker import policy_choices,render_policy_choices
            from .ledger import parse,_read
            print(render_policy_choices(policy_choices(parse(_read(args.input)))))
            return 0
        elif args.command == "select-policy":
            from .policy_comparison import select_policy
            from .ledger import parse,_read
            policy=parse(_read(args.input));selection_input_count=len(policy)if isinstance(policy,list)else 0
            result=select_policy(policy,[{'host':host,'port':int(port),'vantage':vantage}for host,port,vantage in args.endpoint])
        elif args.command == "combine-policies":
            from .policy_comparison import combine_policies
            from .ledger import parse,_read
            result=combine_policies(parse(_read(args.left)),parse(_read(args.right)))
        elif args.command == "compare-policies":
            from .policy_comparison import compare_policies
            from .ledger import parse,_read
            result=compare_policies(parse(_read(args.left)),parse(_read(args.right)))
        elif args.command == "observe-policy":
            if args.html and not args.preview:raise ValueError('collection HTML requires --preview; no collection attempted')
            from .collection import observe_policy, preview_policy
            from .ledger import parse, _read
            operation = preview_policy if args.preview else observe_policy
            result = operation(args.directory, parse(_read(args.expected)), connect_ip=args.connect_ip,
                                    cafile=args.ca_file, timeout=args.timeout)
            code = 0 if args.preview or result["all_verified"] else 2
        elif args.command == "verify-set":
            from .verification_set import verify_set,render_verification_set
            from .ledger import parse,_read
            result=verify_set(parse(_read(args.manifest)),args.manifest.parent)
            print(render_verification_set(result)if args.html else json.dumps(result,indent=2))
            return 0 if result['all_verified']else 2
        elif args.command == "compare-set":
            from .verification_set import compare_set,render_comparison_set
            from .ledger import parse,_read
            result=compare_set(parse(_read(args.manifest)),args.manifest.parent)
            print(render_comparison_set(result)if args.html else json.dumps(result,indent=2))
            return 0 if result['all_verified']and not result['same_key_divergence_found']else 2
        elif args.command == "checkpoint":
            key = load_private(args.directory / "witness.key")
            records = verify(args.directory / "observations.jsonl", key.public_key())
            result = make_checkpoint(records, key)
            exclusive_write(args.output, canonical(result) + b"\n", 0o644)
        elif args.command == "demo":
            from .lab import demo
            result = demo()
        elif args.command == "audit":
            key = load_public(args.public_key)
            checkpoint_data = read_checkpoint(args.checkpoint) if args.checkpoint else None
            records = verify(args.ledger, key, checkpoint_data)
            result = audit(records, load_trust(args.ca_file), at_observed_time=args.at_observed_time)
            code = 0 if result["ok"] else 2
        elif args.command == "combine-bundles":
            from .retention import combine_bundles,inspect_bundle
            from .ledger import parse,_read
            key=load_public(args.public_key)
            left=parse(_read(args.left));right=parse(_read(args.right))
            result=combine_bundles(left,right,key)
            combined_report=inspect_bundle(result,key)
            combined_input_claims=len(left['checkpoints'])+len(right['checkpoints'])
            code=2 if combined_report['conflicting_counts']else 0
        elif args.command == "select-bundle":
            from .retention import select_bundle,inspect_bundle
            from .ledger import parse,_read
            key=load_public(args.public_key)
            original=parse(_read(args.input))
            result=select_bundle(original,key,counts=args.count)
            selection_report=inspect_bundle(result,key)
            selection_original_count=len(original['checkpoints'])
            code=2 if selection_report['conflicting_counts']else 0
        elif args.command == "extract-checkpoint":
            from .retention import extract_checkpoint
            from .ledger import parse, _read
            result=extract_checkpoint(parse(_read(args.input)),load_public(args.public_key),count=args.count,head=args.head)
        elif args.command == "compare-bundles":
            from .retention import compare_bundles
            from .ledger import parse, _read
            result=compare_bundles(parse(_read(args.left)),parse(_read(args.right)),load_public(args.public_key))
            code=2 if result["conflicting_counts"]else 0
        elif args.command == "bundle-picker":
            from .retention import inspect_bundle
            from .ledger import parse,_read
            from .bundle_inspection_view import render_bundle_picker
            bundle=parse(_read(args.input));report=inspect_bundle(bundle,load_public(args.public_key))
            print(render_bundle_picker(bundle,report,parse(_read(args.choices))if args.choices else None))
            return 2 if report['conflicting_counts']else 0
        elif args.command == "inspect-bundle":
            from .retention import inspect_bundle
            from .ledger import parse, _read
            result=inspect_bundle(parse(_read(args.input)),load_public(args.public_key))
            code=2 if result["conflicting_counts"]else 0
        elif args.command in ("export-retained", "import-retained"):
            if args.command == "import-retained" and args.html and not args.preview:
                raise ValueError("checkpoint import HTML requires --preview; no claims published")
            from .retention import export_bundle, retain_bundle
            from .ledger import parse, _read
            key = load_public(args.public_key)
            result = (export_bundle(args.store, key, counts=args.count) if args.command == "export-retained" else
                      retain_bundle(args.store, parse(_read(args.input)), key, preview=args.preview))
            code = 2 if result.get("conflicting_heads") else 0
        elif args.command == "compare-retained":
            from .retention import compare_retained
            result = compare_retained(args.left, args.right, load_public(args.public_key))
            code = 2 if result["needs_attention"] else 0
        elif args.command == "compare-checkpoints":
            result = compare_checkpoints(read_checkpoint(args.left), read_checkpoint(args.right),
                                         load_public(args.left_key), load_public(args.right_key))
            code = 2 if result["relation"] == "conflicting-heads" else 0
        elif args.command == "retain-checkpoint":
            from .retention import retain_checkpoint
            result = retain_checkpoint(args.store, read_checkpoint(args.checkpoint), load_public(args.public_key))
            code = 2 if result["conflicting_heads"] else 0
        elif args.command == "check-retained":
            from .retention import check_retained_history, check_retained_stores
            key = load_public(args.public_key)
            result = (check_retained_history(args.store[0], args.ledger, key) if len(args.store) == 1 else
                      check_retained_stores(args.store, args.ledger, key))
            code = 0 if result["ok"] else 2
        elif args.command == "list-retained":
            from .retention import list_retained
            result = list_retained(args.store, load_public(args.public_key))
            code = 2 if result["conflicting_heads"] else 0
        elif args.command == "recovery-preview":
            from .recovery import recovery_preview
            result = recovery_preview(args.ledger, load_public(args.public_key), args.store)
        elif args.command == "recovery-apply":
            from .ledger import _read, parse
            from .recovery import recovery_apply
            result = recovery_apply(args.ledger, load_public(args.public_key), args.store,
                                    parse(_read(args.plan)), args.evidence, plan_path=args.plan)
        elif args.command == "inspect-checkpoint":
            from .checkpoint_inspection import inspect_checkpoint
            result = inspect_checkpoint(args.checkpoint, load_public(args.public_key))
        elif args.command == "compare":
            histories, keys = [], []
            for name in ("left", "right"):
                anchor = getattr(args, name + "_checkpoint")
                keys.append(load_public(getattr(args, name + "_key")))
                histories.append(verify(getattr(args, name), keys[-1],
                                        read_checkpoint(anchor) if anchor else None))
            result = {"comparisons": compare(*histories),
                      "history": compare_verified_histories(*histories, *keys),
                      "scope": "Latest samples per endpoint; sampling times and vantages can differ. Differences are not attack verdicts."}
            code = 2 if result["history"]["relation"] == "divergent" else 0
        else:
            key = load_public(args.public_key)
            checkpoint_data = read_checkpoint(args.checkpoint) if args.checkpoint else None
            records = verify(args.ledger, key, checkpoint_data)
            result = {"valid": True, "count": len(records), "witness": public_id(key),
                      "head": record_hash(records[-1]) if records else ZERO,
                      "checkpoint_checked": bool(args.checkpoint),
                      "scope": "authenticity and chain consistency; observer truth is not proven"}
            if args.command == "failures":
                from .inventory import failure_streaks
                result = failure_streaks(records)
                code = 2 if result["needs_attention"] else 0
            elif args.command == "failure-details":
                from .failure_details import failure_details, render_failure_details
                result = failure_details(records, args.host, args.port, args.vantage, limit=args.limit)
                print(render_failure_details(result) if args.html else json.dumps(result, indent=2))
                return 2 if result['current_streak_length'] else 0
            elif args.command == "certificate-picker":
                from .certificate_selection import certificate_choices,render_certificate_choices
                from .ledger import _read,parse
                result=certificate_choices(records,result,after_sequence=args.after_sequence,limit=args.limit,selection=parse(_read(args.selection))if args.selection else None)
                print(json.dumps(result,indent=2)if args.json else render_certificate_choices(result))
                return 0
            elif args.command == "compare-certificates":
                from .certificate_pair import compare_captured_certificates
                if args.selection:
                    if args.left_sequence is not None or args.right_sequence is not None:raise ValueError('select captured choices or both manual sequences, not both')
                    from .certificate_selection import selected_pair
                    from .ledger import _read,parse
                    args.left_sequence,args.right_sequence=selected_pair(records,result,parse(_read(args.selection)),complete=True)
                if args.left_sequence is None or args.right_sequence is None:raise ValueError('choose both explicit manual sequences or a complete captured selection')
                result=compare_captured_certificates(records,args.left_sequence,args.right_sequence)
            elif args.command == "history-prefix":
                from .prefix_export import prefix_metadata, render_prefix_metadata
                selected = prefix_metadata(records, args.count, result['witness'])
                if args.jsonl:
                    for record in records[:args.count]: print(canonical(record).decode('utf-8'))
                else: print(render_prefix_metadata(selected) if args.html else json.dumps(selected, indent=2))
                return 0
            elif args.command == "policy-from-samples":
                from .sample_policy import policy_from_samples
                from .policy_picker import render_policy_choices
                selected = policy_from_samples(records, args.sequence)
                if args.html:
                    selected.update(authenticated_history={'witness': result['witness'], 'head': result['head'], 'count': result['count']})
                    print(render_policy_choices(selected))
                else: print(json.dumps(selected['policy'], indent=2))
                return 0
            elif args.command == "certificate-batch":
                from .certificate_batch import certificate_batch
                result=certificate_batch(records,args.sequence,index=args.index)
            elif args.command == "certificate-info":
                from .chain_export import certificate_info
                result = certificate_info(records,args.sequence,args.index)
            elif args.command == "certificate-chain":
                from .chain_export import certificate_chain
                result = certificate_chain(records, args.sequence)
                if not args.json:
                    print(result["pem"], end="")
                    return 0
            elif args.command == "coverage":
                from .inventory import collection_coverage
                from .ledger import _read, parse
                expected_bytes = _read(args.expected)
                policy_sha256 = hashlib.sha256(expected_bytes).hexdigest()
                if args.expected_sha256 is not None and policy_sha256 != args.expected_sha256.lower():
                    raise ValueError("expected manifest SHA-256 does not match --expected-sha256")
                result = collection_coverage(records, parse(expected_bytes), exact=args.exact,
                                             after_sequence=args.after_sequence, attention_only=args.attention_only)
                result["expected_manifest_sha256"] = policy_sha256
                result["expected_manifest_pin_checked"] = args.expected_sha256 is not None
                result["scope"] += f" Expected manifest byte SHA-256: {policy_sha256}."
                if args.expected_sha256 is not None:
                    result["scope"] += " Matched the supplied reference. Trust in that reference is external."
                code = 2 if result["needs_attention"] else 0
                if args.policy_picker:
                    if args.html: raise ValueError('choose coverage HTML or policy picker, not both')
                    from .coverage_picker import coverage_choices, render_coverage_choices
                    report = coverage_choices(result, {'witness': public_id(key), 'count': len(records), 'head': record_hash(records[-1]) if records else ZERO})
                    print(render_coverage_choices(report))
                    return code

            elif args.command == "endpoints":
                from .inventory import endpoint_inventory, collection_policy
                if args.html and args.policy:
                    raise ValueError("HTML inventory cannot be combined with policy export")
                if args.policy and (args.host is not None or args.vantage is not None or args.failed_only):
                    raise ValueError("policy export requires the complete inventory; selection flags are report-only")
                result = collection_policy(records) if args.policy else endpoint_inventory(records)
                if not args.policy and (args.host is not None or args.vantage is not None or args.failed_only):
                    all_rows = result["results"]
                    result["results"] = [row for row in all_rows
                        if (args.host is None or row["host"] == args.host)
                        and (args.vantage is None or row["vantage"] == args.vantage)
                        and (not args.failed_only or row["latest"]["status"] != "verified")]
                    result.update(selected_groups=len(result["results"]),omitted_groups=len(all_rows)-len(result["results"]),
                                  filters={"host":args.host,"vantage":args.vantage,"failed_only":args.failed_only})
                    result["scope"] += " Selection limits output only, all history authenticated. Omitted groups remain outside this view, not healthy or absent."
                if args.html:
                    from .inventory_view import render_inventory
                    print(render_inventory(result))
                    return 0
            elif args.command == "fingerprint-reuse":
                from .reuse import fingerprint_reuse
                result = fingerprint_reuse(records)
            elif args.command == "expiry":
                from .expiry import expiry
                result = expiry(records, as_of=args.as_of, within_days=args.within_days, max_age_seconds=args.max_age_seconds,
                                attention_only=args.attention_only)
                code = 2 if result["needs_attention"] else 0
            elif args.command == "vantages":
                from .vantages import compare_vantages
                result = compare_vantages(records, max_pairs=args.max_pairs)
                code = 0 if result["comparisons_complete"] else 2
            elif args.command == "continuity":
                from .continuity import continuity
                result = continuity(records, as_of=args.as_of, max_gap_seconds=args.max_gap_seconds)
                code = 2 if result["needs_attention"] else 0
            elif args.command == "report":
                result["events"] = changes(records)
            elif args.command == "timeline":
                head = result["head"]
                if args.if_head is not None and args.if_head != head:
                    raise ValueError("timeline history head differs from --if-head; restart from the first page")
                from .evidence import parse_time
                validity_at = parse_time(args.validity_at) if args.validity_at is not None else None
                result = timeline(records, at_observed_time=args.at_observed_time, now=validity_at, host=args.host,
                                  port=args.port, vantage=args.vantage, since=args.since,
                                  until=args.until, changes_only=args.changes_only,
                                  after_sequence=args.after_sequence, limit=args.limit, status=args.status)
                result["history_head"] = head
                result["pagination_scope"] += (
                    f" Verified history head: {head}. Pass it as --if-head to require the same signed history."
                )
                if result["validity_at"] is not None:
                    result["pagination_scope"] += (
                        f" Validity evaluated at {result['validity_at']}. Pass it as --validity-at to reuse this instant."
                    )
                if args.html:
                    from .timeline_view import render_html
                    print(render_html(result, max_rows=args.max_rows))
                    return 0
                if args.csv:
                    from .timeline import render_csv
                    print(render_csv(result), end="")
                    return 0
                if not args.json:
                    print(render_timeline(result))
                    return 0
        if args.command in ("expiry","fingerprint-reuse") and args.html:
            from .certificate_view import render_certificate_review
            print(render_certificate_review(result,args.command))
        elif args.command == "vantages" and args.html:
            from .vantage_view import render_vantages
            print(render_vantages(result))
        elif args.command in ("coverage","continuity") and args.html:
            from .sampling_view import render_sampling
            print(render_sampling(result))
        elif args.command == "audit" and args.html:
            from .audit_view import render_audit
            print(render_audit(result))
        elif args.command == "certificate-batch" and args.html:
            from .certificate_batch import render_certificate_batch
            print(render_certificate_batch(result))
        elif args.command == "compare-certificates" and args.html:
            from .certificate_pair import render_certificate_pair
            print(render_certificate_pair(result))
        elif args.command == "select-policy" and args.html:
            from .policy_comparison import render_policy_selection
            print(render_policy_selection(result,selection_input_count))
        elif args.command == "combine-policies" and args.html:
            from .policy_comparison import render_combined_policy
            print(render_combined_policy(result))
        elif args.command == "compare-policies" and args.html:
            from .policy_comparison import render_policy_comparison
            print(render_policy_comparison(result))
        elif args.command == "observe-policy" and args.html:
            from .collection_preview_view import render_collection
            print(render_collection(result))
        elif args.command == "combine-bundles" and args.html:
            from .bundle_inspection_view import render_combined
            print(render_combined(result,combined_report,combined_input_claims))
        elif args.command == "select-bundle" and args.html:
            from .bundle_inspection_view import render_selection
            print(render_selection(result,selection_report,selection_original_count))
        elif args.command == "compare-bundles" and args.html:
            from .bundle_inspection_view import render_comparison
            print(render_comparison(result))
        elif args.command == "inspect-bundle" and args.html:
            from .bundle_inspection_view import render_bundle
            print(render_bundle(result))
        elif args.command == "recovery-preview" and args.html:
            from .recovery_view import render_recovery
            print(render_recovery(result))
        elif args.command == "compare-checkpoints" and args.html:
            from .checkpoint_pair_view import render_pair
            print(render_pair(result))
        elif args.command == "import-retained" and args.html:
            from .transfer_preview_view import render_transfer
            print(render_transfer(result))
        elif args.command == "compare-retained" and args.html:
            from .retained_comparison_view import render_retained_comparison
            print(render_retained_comparison(result))
        elif args.command in ("inspect-checkpoint","check-retained","list-retained") and args.html:
            from .checkpoint_view import render_checkpoints
            print(render_checkpoints(result))
        else:
            print(json.dumps(result, indent=2, ensure_ascii=True))
        return code
    except (OSError, ValueError, KeyError, TypeError, RecursionError) as exc:
        print(json.dumps({"error": str(exc)}, ensure_ascii=True), file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
