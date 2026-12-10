"""Scoped projections of Junos native XML into the shared statement grammar.

The declarations retain native syntax. Facts keep both paths and physical source
lines. An unrecognized shape in the supported syslog/SNMP collections disqualifies
absence reasoning in that collection rather than inventing an empty inventory.
"""
from .models import Issue

FACILITIES = frozenset({'any','authorization','change-log','conflict-log','daemon',
    'dfc','external','firewall','ftp','interactive-commands','kernel','ntp','pfe',
    'security','user'})
SEVERITIES = frozenset({'any','emergency','alert','critical','error','warning','notice','info','none'})
_HOST_OPTIONS = frozenset({'port','source-address','routing-instance','facility-override',
    'log-prefix','explicit-priority','structured-data','match','match-strings',
    'allow-duplicates','exclude-hostname','transport','tls','tcp-connections',
    'message-size','time-format','retry-count'})
_FILE_OPTIONS = frozenset({'archive','match','match-strings','explicit-priority',
    'structured-data','allow-duplicates','world-readable','no-world-readable',
    'replace-pattern','time-format'})


def canonicalize(parsed):
    if parsed.format != 'xml':
        return parsed
    facts=[]; issues=list(parsed.issues)
    for fact in parsed.facts:
        p=fact.path; removed=set(); scope=None; bad=False
        for i in range(len(p)-2):
            if i in fact.literal_positions:
                continue
            if p[i:i+2] == ('system','syslog') and p[i+2] in ('host','file'):
                scope=p[:i+3]
                tail=i+4
                if len(p) <= tail:
                    bad=True
                    break
                if p[tail] == 'contents':
                    removed.add(tail)
                    # contents is a repeated facility selector, not a generic
                    # transparent XML container elsewhere in the hierarchy.
                    bad=not (len(p)==tail+3 and p[tail+1] in FACILITIES and p[tail+2] in SEVERITIES)
                elif p[tail] in FACILITIES:
                    bad=not (len(p)==tail+2 and p[tail+1] in SEVERITIES)
                else:
                    options=_HOST_OPTIONS if p[i+2]=='host' else _FILE_OPTIONS
                    bad=p[tail] not in options
                break
            if p[i:i+2] == ('snmp','client-list'):
                scope=p[:i+2]; tail=i+3
                if len(p)>tail and p[tail]=='client-address-list':
                    removed.add(tail)
                    bad=len(p) not in (tail+2,tail+3) or len(p)==tail+3 and p[-1]!='restrict'
                else:
                    bad=True
                break
        # Native Junos named input/output filter reference (not input-list).
        for i in range(len(p)-7):
            if (p[i]=='interfaces' and p[i+2]=='unit' and p[i+4]=='family'
                and p[i+5] in ('inet','inet6') and p[i+6]=='filter'
                and p[i+7] in ('input','output')):
                if len(p)==i+10 and p[i+8]=='filter-name':
                    removed.add(i+8)
                elif len(p)!=i+9:
                    scope=p[:i+8];bad=True
        if bad:
            issues.append(Issue(code='UNSUPPORTED_XML_SHAPE',scope=scope or (),
                source_lines=fact.source.source_lines,
                detail='Unrecognized native XML shape in an audited collection; qualified canonical export required'))
        if removed and not bad:
            positions=tuple(j-sum(k<j for k in removed) for j in fact.literal_positions if j not in removed)
            fact=fact.model_copy(update={'path':tuple(v for j,v in enumerate(p) if j not in removed),
                'literal_positions':positions,'native_path':p,'native_literal_positions':fact.literal_positions})
        facts.append(fact)
    return parsed.model_copy(update={'facts':tuple(facts),'issues':tuple(issues)})
