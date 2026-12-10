"""Validate planning contracts, links and source preservation, not product behavior."""
from pathlib import Path
import copy
import hashlib
import json
import re
import sys
from urllib.parse import unquote

ROOT = Path(__file__).resolve().parents[1]
DELIVERIES = {'MVP': 0, 'POST_MVP_PROTOCOLS': 1, 'POST_MVP_MULTI_NODE': 2, 'FUTURE': 3}


def validate_task_fields(task, ids):
    required = ('id','phase','title','goal','spec','scope','files','acceptance','tests','security','quality','complexity','status','definition_of_done','delivery','scope_change')
    assert all(task.get(k) for k in required), f"Missing task evidence field: {task['id']}"
    assert task['complexity'] in {'S','M','L'}, 'Unknown complexity'
    assert task['delivery'] in DELIVERIES, 'Unknown delivery'
    assert task['scope_change'] == 'CR-0001', 'Missing scope amendment'
    assert task['status'] in {'planned', 'in_progress', 'in_review', 'completed'}, 'Unknown task status'
    assert all(1 <= section <= 27 for section in task['spec']), 'Unknown spec section'
    assert all(p in ids for p in task['prerequisites']), f"Unknown prerequisite: {task['id']}"


def validate_dependency_order(by_id):
    for task in by_id.values():
        for prior in task['prerequisites']:
            assert DELIVERIES[by_id[prior]['delivery']] <= DELIVERIES[task['delivery']], f"Later-release dependency: {task['id']} -> {prior}"


def validate_dependency_cycles(by_id):
    done, active = set(), set()
    def visit(task_id):
        assert task_id not in active, f'Dependency cycle at {task_id}'
        if task_id in done:
            return
        active.add(task_id)
        for prior in by_id[task_id]['prerequisites']:
            visit(prior)
        active.remove(task_id)
        done.add(task_id)
    for task_id in by_id:
        visit(task_id)


def validate_tasks(tasks):
    ids = {task['id'] for task in tasks}
    assert len(ids) == len(tasks), 'Duplicate task ID'
    by_id = {task['id']: task for task in tasks}
    for task in tasks:
        validate_task_fields(task, ids)
    validate_dependency_order(by_id)
    validate_dependency_cycles(by_id)
    for task in tasks:
        if task['status'] != 'planned':
            assert all(by_id[p]['status'] == 'completed' for p in task['prerequisites']), f"Unfinished prerequisite: {task['id']}"
    assert 'P3-07' in by_id['P4-08']['prerequisites'], 'Missing required secure-DNS gate'
    assert 'P2-07' in by_id['P2-05']['prerequisites'], 'Missing required catalog gate'
    assert 'P4-01' in by_id['P3-01']['prerequisites'], 'Missing required current-admission gate'
    return ids


def invalid_task_cases(tasks):
    invalid = []
    missing = copy.deepcopy(tasks); missing[0]['acceptance'] = ''; invalid.append(missing)
    unknown = copy.deepcopy(tasks); unknown[0]['prerequisites'] = ['MISSING']; invalid.append(unknown)
    cycle = copy.deepcopy(tasks); cycle[0]['prerequisites'] = [cycle[1]['id']]; cycle[1]['prerequisites'] = [cycle[0]['id']]; invalid.append(cycle)
    duplicate = copy.deepcopy(tasks); duplicate.append(duplicate[0]); invalid.append(duplicate)
    later = copy.deepcopy(tasks)
    next(t for t in later if t['id'] == 'P4-05')['prerequisites'].append('P5-02')
    invalid.append(later)
    insecure = copy.deepcopy(tasks)
    next(t for t in insecure if t['id'] == 'P4-08')['prerequisites'].remove('P3-07')
    invalid.append(insecure)
    unpinned = copy.deepcopy(tasks)
    next(t for t in unpinned if t['id'] == 'P2-05')['prerequisites'].remove('P2-07')
    invalid.append(unpinned)
    unknown_status = copy.deepcopy(tasks); unknown_status[0]['status'] = 'unknown'; invalid.append(unknown_status)
    premature = copy.deepcopy(tasks)
    next(t for t in premature if t['id'] == 'P0-01')['status'] = 'planned'
    next(t for t in premature if t['id'] == 'P0-02')['status'] = 'in_progress'
    invalid.append(premature)
    reasons = ('Missing task evidence field', 'Unknown prerequisite', 'Dependency cycle',
               'Duplicate task ID', 'Later-release dependency',
               'Missing required secure-DNS gate', 'Missing required catalog gate',
               'Unknown task status', 'Unfinished prerequisite')
    return list(zip(invalid, reasons))


def self_test(tasks):
    cases = invalid_task_cases(tasks)
    for mutated, reason in cases:
        try:
            validate_tasks(mutated)
        except AssertionError as error:
            assert reason in str(error), f'Wrong negative-test rejection: {error}'
            continue
        raise AssertionError('Negative validator self-test was incorrectly accepted')
    return len(cases)


def validate_release(tasks):
    by_id = {task['id']: task for task in tasks}
    counts = {d: sum(t['delivery'] == d for t in tasks) for d in DELIVERIES}
    assert counts == {'MVP': 61, 'POST_MVP_PROTOCOLS': 11, 'POST_MVP_MULTI_NODE': 11, 'FUTURE': 5}, 'Unexpected delivery inventory'
    def ancestors(task_id):
        result = set()
        for prior in by_id[task_id]['prerequisites']:
            result.add(prior)
            result.update(ancestors(prior))
        return result
    release = ancestors('P11-06') | {'P11-06'}
    assert release == {t['id'] for t in tasks if t['delivery'] == 'MVP'}, 'MVP release must cover all and only current tasks'
    for task in tasks:
        if task['delivery'] == 'POST_MVP_PROTOCOLS':
            assert 'P11-06' in ancestors(task['id']), 'Protocol expansion must follow MVP release'
    return counts, release


def validate_requirement_mapping(item, by_id, ids):
    assert item['tasks'] and all(task in ids for task in item['tasks']), f"Unmapped requirement {item['id']}"
    assert item['delivery'] == sorted({by_id[t]['delivery'] for t in item['tasks']}), 'Stale trace delivery'
    assert (ROOT/item['source_file']).is_file(), 'Invalid trace source'


def validate_deferred_requirements(indexed):
    for number in range(7, 11):
        item = indexed[f'R-24.1-{number:02}']
        assert item['delivery'] == ['POST_MVP_PROTOCOLS'] and 'pending' in item['scope'], 'Original engine checklist must remain deferred, not passed as MVP'


def validate_scope_amendments(plan, indexed):
    amendment = indexed['R-CR-0001']
    assert amendment['source_file'] == 'docs/architecture/adr/ADR-0016-dns-proxy-mvp-before-tunnels.md'
    assert amendment['kind'] == 'Accepted user instruction'
    proposal = indexed['R-CR-0002']
    assert proposal['kind'] == 'Accepted user instruction', 'Missing accepted CR-0002 trace'
    assert proposal['source_file'] == 'docs/architecture/adr/ADR-0017-profile-endpoint-dns-product-model.md'
    assert plan['design_proposals'][0]['status'] == 'accepted'


def validate_traceability(plan, trace, ids):
    by_id = {task['id']: task for task in plan['tasks']}
    for item in trace['requirements']:
        validate_requirement_mapping(item, by_id, ids)
    indexed = {item['id']: item for item in trace['requirements']}
    assert len(indexed) == len(trace['requirements']) == 188, 'Unexpected trace inventory'
    validate_deferred_requirements(indexed)
    validate_scope_amendments(plan, indexed)


def validate_source_hashes(trace):
    source = ROOT/'DRouteX_Project_Specification_EN.md'
    assert hashlib.sha256(source.read_bytes()).hexdigest() == trace['source_sha256'], 'English source changed'
    ru = ROOT/'DRouteX_Project_Specification_RU.md'
    assert hashlib.sha256(ru.read_bytes()).hexdigest() == '70580392213dd07f8d015c1a161f088f8e5776a7454789712ec9f7863df52686', 'Russian source changed'


def validate_source_specs(trace):
    validate_source_hashes(trace)
    source = ROOT/'DRouteX_Project_Specification_EN.md'
    headings = re.findall(r'^###? (\d+(?:\.\d+)?)\. ', source.read_text(encoding='utf-8'), flags=re.M)
    mapped = {item['section'] for item in trace['requirements']}
    assert set(headings) <= mapped, 'A spec heading was not considered'
    assert {str(i) for i in range(1,28)} <= mapped, 'A top-level spec section was omitted'
    return headings


def validate_links():
    docs = list((ROOT/'docs').rglob('*.md')) + [ROOT/'README.md', ROOT/'AGENTS.md']
    broken = []
    link_count = 0
    for doc in docs:
        content = re.sub(r'```.*?```', '', doc.read_text(encoding='utf-8'), flags=re.S)
        for target in re.findall(r'\]\(([^)]+)\)', content):
            target = target.strip('<> ').split('#')[0]
            if not target or re.match(r'^[a-zA-Z]+:', target):
                continue
            link_count += 1
            resolved = (doc.parent/unquote(target)).resolve()
            if not resolved.exists():
                broken.append(f'{doc.relative_to(ROOT)} -> {target}')
    assert not broken, '\n'.join(broken)
    return link_count


def validate_adr(adr):
    content = adr.read_text(encoding='utf-8')
    expected = 'Accepted' if adr.name.startswith(('ADR-0016-', 'ADR-0017-')) else 'Proposed'
    assert f'Status: **{expected}**' in content
    for section in ('Context','Decision','Alternatives','Reasons','Consequences','Risks','Validation approach'):
        assert f'## {section}' in content, f'{adr.name}: {section}'


def validate_adrs():
    adrs = list((ROOT/'docs/architecture/adr').glob('ADR-*.md'))
    assert len(adrs) == 17
    assert {p.name.split('-')[1] for p in adrs} == {f'{n:04}' for n in range(1,18)}
    for adr in adrs:
        validate_adr(adr)
    return adrs


def validate_client_qualification(plan, by_id):
    decision = plan.get('dns_client_qualification_decision', {})
    assert decision.get('status') == 'accepted' and decision.get('source'), 'Missing owner DNS client qualification decision'
    assert (decision.get('package'), decision.get('version'), decision.get('features')) == ('hickory-net', '0.26.3', ['tokio']), 'Unexpected client qualification profile'
    assert decision.get('default_features') is False and decision.get('production_adoption') is False, 'Client qualification must remain isolated'
    assert by_id['P3-01']['status'] == 'completed', 'DNS transport prerequisite remains open'
    validation = plan.get('dns_client_validation_decision', {})
    assert validation.get('status') == 'accepted' and validation.get('source'), 'Missing owner client validation decision'
    assert validation.get('production_adoption') is False, 'Client validation must remain isolated'
    assert validation.get('profile') == {'max_message_bytes': 4096, 'udp_datagrams': 16,
        'tcp_received_bytes': 65568, 'io_operations_per_direction': 256, 'written_bytes': 4098,
        'candidates': 16, 'attempt_ms': 500, 'cleanup_ms': 3000}, 'Unexpected client validation profile'


def validate_forwarding(plan, by_id):
    authorization = plan['execution_authorization']
    assert authorization.get('decision') == 'smartdns_binding_decision', 'Unexpected active execution decision'
    assert authorization.get('additional_scope') == ['P4-02', 'P4-03', 'P4-04', 'P6-02', 'P3-07'], 'Unexpected additional execution scope'
    assert authorization.get('management_continuation'), 'Missing management continuation authorization'
    assert authorization.get('secure_dns_continuation'), 'Missing secure DNS continuation authorization'
    decision = plan.get('dns_forwarding_decision', {})
    assert decision.get('status') == 'accepted' and decision.get('source'), 'Missing owner forwarding decision'
    assert decision.get('production_adoption') == 'conditional', 'Forwarding adoption requires its application proof'
    assert (decision.get('package'), decision.get('version'), decision.get('features')) == ('hickory-net', '0.26.3', ['tokio']), 'Unexpected production client profile'
    assert decision.get('default_features') is False, 'Unexpected production client defaults'
    assert by_id['P3-02']['status'] in {'in_progress', 'in_review', 'completed'}, 'Forwarding stage has not started'
    for prerequisite in ('client_qualification', 'documentation_gate'):
        evidence = decision.get(prerequisite, {})
        assert evidence.get('status') == 'passed' and evidence.get('source') and evidence.get('merge') and evidence.get('main_run') and evidence.get('reports_processed') is True, 'Missing checked forwarding prerequisite'
    assert decision.get('profile') == {
        'resource_bytes': 4096, 'groups': 64, 'members_per_group': 2, 'total_members': 128,
        'port': 53, 'transports': ['udp_tcp', 'tcp'], 'fallback': ['none', 'on_failure'],
        'public_numeric_only': True, 'dnssec': 'notimp', 'forwarding_slots_node': 8,
        'forwarding_slots_group': 2, 'wire_reservation_bytes': 131072, 'self_addresses': 256,
        'member_ms': 500, 'processor_ms': 1500, 'query_ms': 2000,
        'cleanup_ms': 3000, 'shutdown_ms': 5000, 'wire_queries': 4,
    }, 'Unexpected forwarding profile'


def validate_cache(plan, by_id):
    decision = plan.get('dns_cache_decision', {})
    assert decision.get('status') == 'accepted' and decision.get('source'), 'Missing owner cache decision'
    assert by_id['P3-02']['status'] == 'completed', 'Cache forwarding prerequisite not complete'
    assert by_id['P3-03']['status'] in {'in_progress', 'in_review', 'completed'}, 'Cache stage has not started'
    assert decision.get('contract') == 'docs/planning/P3_03_CACHE_CONTRACT.md', 'Missing cache contract'
    assert decision.get('profile') == {
        'persistent_bytes_node': 16777216, 'entries_node': 2048,
        'persistent_bytes_scope': 2097152, 'entries_scope': 256,
        'message_bytes': 4096, 'positive_ttl_seconds': 3600,
        'negative_ttl_seconds': 60, 'eviction': 'fifo', 'coalescing': False,
        'failure_cache': False, 'stale_serving': False, 'cross_generation_reuse': False,
    }, 'Unexpected cache profile'
    evidence = decision.get('forwarding_prerequisite', {})
    assert evidence.get('status') == 'passed' and evidence.get('merge') and evidence.get('main_run') and evidence.get('source') and evidence.get('reports_processed') is True, 'Missing checked cache prerequisite'


def validate_override(plan, by_id):
    assert by_id['P3-03']['status'] == 'completed', 'P3-04 prerequisite incomplete'
    assert by_id['P3-04']['status'] in {'in_progress', 'in_review', 'completed'}, 'P3-04 has not started'
    override = plan.get('dns_override_decision', {})
    assert override.get('status') == 'accepted' and override.get('source') and override.get('contract') == 'docs/planning/P3_04_OVERRIDE_REVIEW.md', 'Missing P3-04 decision'


def validate_management_authentication(plan, by_id):
    management = plan.get('management_auth_decision', {})
    assert management.get('status') == 'accepted' and management.get('source'), 'Missing P6-01 decision'
    assert management.get('contract') == 'docs/planning/P6_01_AUTH_CONTRACT.md', 'Missing P6-01 contract'
    task = by_id['P6-01']
    assert task['status'] in {'in_progress', 'in_review', 'completed'}, 'P6-01 has not started'
    assert all(by_id[prerequisite]['status'] == 'completed' for prerequisite in task['prerequisites']), 'P6-01 prerequisite incomplete'


def validate_review_boundary(plan):
    assert plan['foundation_review']['status'] == 'accepted', 'Missing owner acceptance'
    assert plan['foundation_review']['source'], 'Missing owner decision evidence'
    assert plan['execution_authorization']['through_task'] == 'P3-06', 'Unexpected execution boundary'
    assert plan['execution_authorization']['source'], 'Missing stage authorization'
    by_id = {task['id']: task for task in plan['tasks']}
    assert by_id['P0-01']['status'] == 'completed', 'Foundation gate is still open'
    assert by_id['P0-02']['status'] == 'completed', 'Workspace gate is still open'
    assert by_id['P0-05']['status'] == 'completed', 'Dependency qualification gate is still open'
    assert by_id['P1-01']['status'] == 'completed', 'Domain identity gate is still open'
    assert by_id['P1-02']['status'] == 'completed', 'Configuration boundary gate is still open'
    assert by_id['P1-03']['status'] == 'completed', 'Storage gate is still open'
    assert by_id['P1-04']['status'] == 'completed', 'Draft provenance gate is still open'
    assert by_id['P1-07']['status'] == 'completed', 'Secret storage gate is still open'
    assert by_id['P1-05']['status'] == 'completed', 'Snapshot authentication gate is still open'
    activation = plan['activation_storage_decision']
    assert activation['status'] == 'accepted' and activation['source'], 'Missing owner activation storage decision'
    assert by_id['P1-06']['status'] == 'completed', 'Activation recovery gate is still open'
    domain = plan['domain_normalization_decision']
    assert domain['status'] == 'accepted' and domain['source'], 'Missing owner domain profile decision'
    assert by_id['P2-01']['status'] == 'completed', 'Domain normalization gate is still open'
    evaluation = plan['policy_evaluation_decision']
    assert evaluation['status'] == 'accepted' and evaluation['source'], 'Missing owner scoped evaluation decision'
    assert by_id['P2-02']['status'] == 'completed', 'Scoped selection gate is still open'
    publication = plan['publication_validation_decision']
    assert publication['status'] == 'accepted' and publication['source'], 'Missing owner publication validation decision'
    assert by_id['P2-03']['status'] == 'completed', 'Publication validation gate is still open'
    action = plan['action_resolution_decision']
    assert action['status'] == 'accepted' and action['source'], 'Missing owner strict action decision'
    assert by_id['P2-04']['status'] == 'completed', 'Strict action gate is still open'
    imports = plan['catalog_import_decision']
    assert imports['status'] == 'accepted' and imports['source'], 'Missing owner catalog import decision'
    assert by_id['P2-07']['status'] == 'completed', 'Local catalog gate is still open'
    compilation = plan['compilation_decision']
    assert compilation['status'] == 'accepted' and compilation['source'], 'Missing owner complete compilation decision'
    assert by_id['P2-05']['status'] == 'completed', 'Complete compilation gate is still open'
    explanation = plan['explain_simulation_decision']
    assert explanation['status'] == 'accepted' and explanation['source'], 'Missing owner Explain/simulation decision'
    assert by_id['P2-06']['status'] == 'completed', 'Explain/simulation gate is still open'
    order = plan['authorization_before_dns_decision']
    assert order['status'] == 'accepted' and order['source'], 'Missing owner authorization-before-DNS decision'
    binding = plan['runtime_binding_decision']
    assert binding['status'] == 'accepted' and binding['source'], 'Missing owner current authorization decision'
    assert by_id['P4-01']['status'] == 'completed', 'Current authorization gate is still open'
    transport = plan['dns_transport_decision']
    assert transport['status'] == 'accepted' and transport['source'], 'Missing owner DNS transport decision'
    timeout = plan['dns_transport_timeout_decision']
    assert timeout['status'] == 'accepted' and timeout['source'], 'Missing owner DNS timeout allocation decision'
    binding = plan['dns_transport_binding_decision']
    assert binding['status'] == 'accepted' and binding['source'], 'Missing owner UDP binding decision'
    checkpoint = plan['dns_transport_checkpoint_wait_decision']
    assert checkpoint['status'] == 'accepted' and checkpoint['source'], 'Missing owner checkpoint wait decision'
    validate_client_qualification(plan, by_id)
    validate_forwarding(plan, by_id)
    validate_cache(plan, by_id)
    validate_override(plan, by_id)
    assert by_id['P3-04']['status'] == 'completed', 'P3-05 prerequisite incomplete'
    compatibility = plan.get('dns_compatibility_decision', {})
    assert compatibility.get('status') == 'accepted' and compatibility.get('source') and compatibility.get('contract') == 'docs/planning/P3_05_COMPATIBILITY_REVIEW.md', 'Missing P3-05 decision'
    assert by_id['P3-05']['status'] in {'in_progress', 'in_review', 'completed'}, 'P3-05 has not started'
    assert by_id['P3-05']['status'] == 'completed', 'P3-06 prerequisite incomplete'
    binding_profile = plan.get('smartdns_binding_decision', {})
    assert binding_profile.get('status') == 'accepted' and binding_profile.get('source') and binding_profile.get('contract') == 'docs/planning/P3_06_BINDING_PROPOSAL.md', 'Missing P3-06 decision'
    assert by_id['P3-06']['status'] in {'in_progress', 'in_review', 'completed'}, 'P3-06 has not started'
    signature = plan['snapshot_auth_qualification_decision']
    assert signature['status'] == 'accepted' and signature['source'], 'Missing owner signature qualification decision'
    assert plan['secret_storage_decision']['status'] == 'accepted' and plan['secret_storage_decision']['source'], 'Missing owner secret storage decision'
    assert plan['draft_revision_decision']['status'] == 'accepted' and plan['draft_revision_decision']['source'], 'Missing owner draft revision decision'
    validate_management_authentication(plan, by_id)
    allowed = {
        'P0-01', 'P0-02', 'P0-03', 'P0-04', 'P0-05',
        'P1-01', 'P1-02', 'P1-03', 'P1-04', 'P1-05', 'P1-06', 'P1-07',
        'P2-01', 'P2-02', 'P2-03', 'P2-04', 'P2-05', 'P2-06', 'P2-07',
        'P3-01', 'P3-02', 'P3-03', 'P3-04', 'P3-05', 'P3-06', 'P4-01', 'P6-01',
        *plan['execution_authorization']['additional_scope'],
    }
    assert all(task['status'] == 'planned' for task in plan['tasks'] if task['id'] not in allowed), 'Work exceeds authorized scope'
    assert plan['network_lab_decision']['source'], 'Missing lab authorization'
    assert by_id['P0-03']['status'] == 'completed', 'Native Debian 13 fixture gate is not complete'
    native = plan['network_lab_decision'].get('native_acceptance', {})
    assert native.get('status') == 'passed' and native.get('source') and native.get('report_sha256'), 'Missing native Debian 13 evidence or authorization'
    assert (ROOT/'Cargo.toml').is_file() and (ROOT/'Cargo.lock').is_file(), 'Missing workspace'
    assert {p.name for p in (ROOT/'crates').iterdir()} == {'droutex-common', 'droutex-config', 'droutex-policy', 'droutex-storage', 'droutex-security', 'droutex-core', 'droutex-dns', 'droutex-gateway', 'droutex-api'}, 'Unexpected crate inventory'
    assert not (ROOT/'apps').exists(), 'The separate apps directory is outside current scope'
    agents = (ROOT/'AGENTS.md').read_text(encoding='utf-8')
    assert 'mcp__node_repl__js' in agents and 'sky.list_apps()' in agents and 'browser-only' in agents


def main():
    plan = json.loads((ROOT/'docs/planning/backlog.json').read_text(encoding='utf-8'))
    ids = validate_tasks(plan['tasks'])
    counts, release = validate_release(plan['tasks'])
    trace = json.loads((ROOT/'docs/planning/traceability.json').read_text(encoding='utf-8'))
    validate_traceability(plan, trace, ids)
    headings = validate_source_specs(trace)
    link_count = validate_links()
    adrs = validate_adrs()
    validate_review_boundary(plan)
    negatives = self_test(plan['tasks']) if '--self-test' in sys.argv else 0
    result = {'status':'passed','scope_amendment':'CR-0001','accepted_design':'CR-0002','execution_boundary':'P3-06','tasks':len(ids),'deliveries':counts,'mvp_release_dependency_closure':len(release),'requirements':len(trace['requirements']),'source_headings':len(headings),'local_links_checked':link_count,'adrs':len(adrs),'accepted_adrs':2,'negative_validator_cases':negatives,'source_specs_unchanged':True,'workspace_crates':len(list((ROOT/'crates').iterdir())),'runtime_implementation_absent':False}
    result['active_execution_decision'] = plan['execution_authorization']['decision']
    (ROOT/'docs/environment').mkdir(parents=True, exist_ok=True)
    (ROOT/'docs/environment/planning-verification.json').write_text(json.dumps(result,indent=2),encoding='utf-8')
    print(json.dumps(result))


if __name__ == '__main__':
    main()
