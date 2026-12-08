"""Observable calculations and policy validation, separate from model inference."""
from collections import Counter
from datetime import datetime, timezone


def metrics(context):
    rows=context.get('activity') or []
    counts=dict(Counter(row['event_type'] for row in rows))
    stamps=sorted(datetime.fromisoformat(r['collected_at']) for r in rows)
    span=(stamps[-1]-stamps[0]).total_seconds() if len(stamps)>1 else 0
    result={'evidence_count':len(rows),'counts_by_event':counts,
        'observed_span_seconds':span,
        'events_per_second':round(len(rows)/span,3) if span>0 else None,
        'rate_basis':'bounded Wazuh alert sample, NOT all MQTT traffic',
        'simulated_records':sum(r.get('simulated') is True for r in rows),
        'sample_truncated':context['coverage']['history_scan_truncated'],
        'physical_impact_verified':False,
        'identity_verified_for_containment':context['incident'].get('actor') in
            ('physical01-tester','lab-denied-test','lab-rate-test'),
        'note':'Measured features; no weighted risk score or fabricated probability.'}
    if context['incident']['rule_id']=='110200':
        result['light_policy_observation_span_seconds']=(context.get('alert') or {}).get('payload',{}).get('observed_span_seconds')
    return result


def response_proposals(assessment,context,now=None,investigation=None):
    """The model selects advice; this layer checks executability, never executes."""
    incident=context['incident'];now=now or datetime.now(timezone.utc)
    age=(now-datetime.fromisoformat(incident['alert_time'])).total_seconds()
    actor=incident.get('actor');status=incident['status'];result=[]
    for code in assessment['recommendation_codes']:
        if incident['rule_id']=='110200' and code in ('restore_light_auto','review_light_policy','review_history','validate_measurements'):
            mutation=code=='restore_light_auto'
            eligible=mutation and status=='review_required' and -5<=age<=1800
            result.append({'recommendation':code,'soar_action':'restore_light_auto' if mutation else 'review_light_policy',
                'target':'esp32-s3-01','executable_after_approval':eligible,'requires_operator_approval':mutation,
                'policy_reason':'fresh_incident_pending_independent_light_evidence_check' if mutation else 'read_only_collection_available',
                'verification':'same-command device execution plus fresh auto state; physical lamp observation required; HTTP not isolated'})
            continue
        readonly = ('collect_network_evidence' if code in ('collect_network_evidence','check_connectivity') and incident['rule_id'] in ('110170','110171')
            else 'review_acl' if code=='review_acl' and incident['rule_id']=='110101'
            else 'verify_replay_protection' if code in ('verify_replay_protection','review_history') and incident['rule_id'] in ('110190','110150') else None)
        supported=code=='contain_identity'
        eligible=(supported and actor in ('physical01-tester','lab-denied-test','lab-rate-test')
            and status in ('awaiting_approval','action_failed') and -5<=age<=600)
        no_basis=bool(supported and investigation is not None and not (investigation.get('response_basis') or {}).get('contain_identity_justified'))
        if no_basis:eligible=False
        result.append({'recommendation':code,'soar_action':'restrict' if supported else readonly,
            'target':actor if supported else None,'executable_after_approval':eligible,
            'requires_operator_approval':supported,
            'policy_reason':('acl_already_blocked_no_additional_reason' if no_basis and (investigation.get('response_basis') or {}).get('acl_blocked_request') else
                'no_evidence_basis_for_containment' if no_basis else
                'eligible_pending_independent_engine_check' if eligible else
                'identity_status_or_freshness_gate_failed' if supported else
                'read_only_collection_available' if readonly else 'investigation_task_no_mutation_adapter'),
            'verification':'MQTT authorization probe and restored ACL hash' if supported else None})
    # Confirmed replay (110150): the duplicate request_id and the original caller are evidence enough to propose
    # containment of the caller's identity. The proposal is deterministic, not left to the model's choice.
    basis=(investigation or {}).get('response_basis') or {}
    if incident['rule_id']=='110150' and basis.get('contain_identity_justified') and not any(r['recommendation']=='contain_identity' for r in result):
        eligible=(actor in ('physical01-tester','lab-denied-test','lab-rate-test') and status in ('awaiting_approval','action_failed') and -5<=age<=600)
        result.append({'recommendation':'contain_identity','soar_action':'restrict','target':actor,'executable_after_approval':eligible,
            'requires_operator_approval':True,'policy_reason':'eligible_pending_independent_engine_check' if eligible else 'identity_status_or_freshness_gate_failed',
            'verification':'MQTT authorization probe and restored ACL hash'})
    return result
