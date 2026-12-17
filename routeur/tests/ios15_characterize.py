"""Characterization snapshots, no acceptance oracle. Run from routeur/ with PYTHONPATH=.; synthetic inputs only."""
from hashlib import sha256
import json
from pathlib import Path
from types import SimpleNamespace

from schemas.operational_evidence_v1 import EvidenceNeed, SecurityContext
from show_parsers.needs import evidence_needs
from web_analysis import analyze_request

CFG = 'version 15.5\nhostname R1\ninterface GigabitEthernet0/0\n no ip address\n!\nend\n'
OFF = '%SNMP agent not enabled'
ON = 'Chassis: C1\n0 SNMP packets input\n0 SNMP packets output\nSNMP logging: disabled'
HOST = 'Notification host: 192.0.2.8 udp-port: 162 type: inform\nuser: TEST security model: v2c\ntraps: 00001000.00000000.00000000'


def cap(cmd, body, **kw):
    return dict(command='show snmp' + cmd, output=body, declared_completeness='complete', **kw)


def probe():
    off = cap('', OFF)
    via = cap(' community', OFF)
    row = 'Community name: public\nCommunity Index: public\nCommunity SecurityName: public\nstorage-type: read-only active access-list: 10'
    for name, captures in {
        'via': [via], 'opposite': [via, cap('', ON)], 'active': [cap(' community', row)],
        'inactive': [cap(' community', row.replace(' active', ' inactive'))],
        'duplicate': [off, off], 'foreign': [cap('', 'R2#show snmp\n'+OFF+'\nR2#')],
        'dates': [dict(off, collected_at=f'2026-01-0{i}T00:00:00Z') for i in (1, 2)],
        'capacity': [off]*16, 'invalid': [cap(' community','% Invalid input detected')],
        'host': [cap(' host', HOST)], 'ineligible': [], 'stale': [], 'configured': [],
    }.items():
        cfg = CFG
        ctx = dict(snmp_required=False)
        if name == 'host':
            cfg = CFG.replace('end\n', 'snmp-server host 192.0.2.8 traps version 2c TEST\nend\n')
            ctx = dict(snmp_required=True, snmp_notifications_required=True)
        if name in ('ineligible','stale'):
            ctx = dict(snapshot_id=sha256(cfg.encode()).hexdigest() if name=='ineligible' else '0'*64,
                       external_interfaces=['GigabitEthernet0/0'], high_risk_interfaces=[], interface_classification_complete=True)
        payload = dict(configuration=cfg, input_completeness='complete', audit_mode='configuration_only')
        if name != 'configured':
            payload.update(audit_mode='enriched', security_context=ctx, show_outputs=captures)
        try:
            r = analyze_request(payload)
        except ValueError as exc:
            print(name, type(exc).__name__, flush=True)
            continue
        bundle = r.operational_evidence
        print(name, ''.join('-' if f.status.value=='NOT_APPLICABLE' else f.status.value[0] for f in r.audit.findings
                            if f.check_id.startswith('CIS-1.5.') or f.check_id=='CIS-3.1.4'),
              [(c.result.status,c.diagnostics,c.time_relation) for c in bundle.captures[:2]] if bundle else [],
              [(n.reason_code,n.controls) for n in bundle.needs if any(c.startswith('1.5.') for c in n.controls)] if bundle else [],
              flush=True)
    reasons = {cid: EvidenceNeed(controls=(cid,), reason_code=code) for cid,code in
               [('1.5.1','SOURCE_CONFLICT'),('3.1.4','INVENTORY_INCOMPLETE')]}
    try:
        print(evidence_needs(SimpleNamespace(findings=[],scope=None),SecurityContext(),reasons))
    except ValueError as exc:
        print('two_needs',type(exc).__name__)


if __name__=='__main__':
    probe()
