"""Per-object decisions and technical failures are disjoint."""
from ..models import Model
from .catalogue import VERDICTS


class Report(Model):
    engine_version: str = '2.0.1'
    profile: dict
    source: dict
    counts: dict
    execution: dict
    metrics: dict
    findings: list[dict]
    technical_errors: list[dict]


def aggregate(statuses, quantifier, errors=False):
    decisive = 'PASS' if quantifier == 'exists' else 'FAIL'
    if decisive in statuses:
        return decisive
    if errors:
        return None
    return next(value for value in ('UNKNOWN','PASS','FAIL','NOT_APPLICABLE') if value in statuses)


class Decisions:
    def __init__(self, resolution, credentials):
        self.r = resolution
        self.credentials = credentials
        self.objects = {}
        self.errors = []
        self.current = {}

    def start(self, control):
        self.current = control
        self.rows = self.objects[control['id']] = []

    def error(self, cause, evidence=(), target='équipement'):
        if self.credentials.matches(target):
            target = '[masqué]'
        item = dict(check_id=self.current['id'], cause=cause, lines=sorted(set(evidence)), object=target)
        if item not in self.errors:
            self.errors.append(item)

    def add(self, status, observed, facts=(), target='équipement', *, origin=None, reason=None, states=()):
        from .resolution import lines
        facts = list(facts) + [fact for state in states for fact in state.facts]
        evidence = lines(facts)
        target = '[masqué]' if self.credentials.matches(target) else target
        if any(state.origin == 'conflict' for state in states) or any(f.state != 'declared' for f in facts):
            self.error('Déclaration contradictoire ou non qualifiée', evidence, target)
            return
        # Ambiguity matters for the consulted definition only.
        for fact in facts:
            if fact.key in ('acl','v1_acl6','traffic_policy','v1_traffic_class','traffic_behavior',
                            'v1_traffic_shared','route_policy'):
                unknown = self.r.uncertain_children[fact.lines[0]]
                if unknown:
                    self.error('Critère ou action non interprété dans la définition', evidence + unknown, target)
                    return
        if self.credentials.matches(observed):
            observed = '[masqué]'
        if isinstance(status, bool):
            status = 'PASS' if status else 'FAIL'
        if status not in VERDICTS:
            raise ValueError('INVALID_HUAWEI_DECISION')
        external = self.current['external'] if status == 'UNKNOWN' else None
        if status == 'UNKNOWN' and not external:
            raise ValueError('UNDECLARED_EXTERNAL_REQUIREMENT')
        explanation = reason or {
            'UNKNOWN': f'{external}. Le rôle ou le dimensionnement attendu ne figure pas dans les déclarations.',
            'NOT_APPLICABLE': 'Fonction absente, désactivée ou hors de la portée indiquée.',
            'PASS': 'La propriété configurée satisfait le critère.',
            'FAIL': 'La protection requise est absente ou la valeur contrevient au critère.',
        }[status]
        if any(f.lines[0] in self.r.inherited for f in facts):
            origin = 'inherited'
        sources = [s.public() for s in states]
        self.rows.append(dict(object=target, status=status, observed=observed,
                              expected=self.current['expected'], lines=evidence, explanation=explanation,
                              origin=origin or (states[0].origin if states else 'explicit' if facts else 'absence'),
                              resolution=sources, missing_external=external,
                              comparison_executed=status in ('PASS','FAIL')))

    def unique(self, facts, target):
        if len(facts) > 1 and len({(f.key,str(f.value)) for f in facts}) > 1:
            from .resolution import lines
            self.error('Déclarations concurrentes pour la même propriété', lines(facts), target)
            return False
        return True

    def acl(self, bindings, base=(), target='équipement', family='ipv4', consumer='filter', optional=False):
        if not bindings and optional:
            self.add('UNKNOWN', 'Fonction active sans filtre déclaré', base, target)
            return
        if not self.unique(bindings, target):
            return
        if any(f.state!='declared' for f in bindings):
            from .resolution import lines
            self.error('Liaison ACL contradictoire ou non qualifiée', lines(bindings), target)
            return
        valid, observed, facts = self.r.acl_path(next(iter(bindings), None), family, consumer)
        self.add(valid, observed, [*base, *facts], target, origin='reference')

    def evidence(self, line):
        position = self.positions[line]
        statement = self.r.config.parsed.statements[position]
        fact = self.r.anchors[line]
        inherited = line in self.r.inherited
        changes = {
            'shutdown':'fermeture administrative → état ouvert faux',
            'v1_snmp_group_acl':'groupe SNMPv3 avec référence ACL conservée',
            'ntp_server_disabled':'désactivation → serveur NTP actif faux',
            'ssh_source_all_positive':'activation → écoute générale vraie',
            'telnet_enable':'activation → serveur Telnet actif vrai',
            'telnet_disable':'désactivation → serveur Telnet actif faux',
        }
        origin = 'inherited' if inherited else 'explicit'
        transformation = changes.get(statement.command,
            'projection du groupe appliqué' if inherited else
            'normalisation de la variante' if statement.command!=fact.key else 'typage de la déclaration')
        value = fact.value
        if self.credentials.matches(value):
            value = '[masqué]'
        return dict(json_pointer=f'/parsed/statements/{position}',observed_value=dict(
            line=line,syntax_key=statement.command,key=fact.key,semantic_key=fact.key,
            fact_pointer=self.fact_pointers[id(fact)],resolved_value=value,
            origin=origin,transformation=transformation))

    def finish(self, issues):
        cid = self.current['id']
        for s in issues:
            if cid in ('MP-19','MP-30') and s.impact_namespace in ('ip.address','ipv6.address','ip.binding'):
                # An unparsed local address can invalidate an apparently remote IP.
                affected = [row for row in self.rows if row['status']=='PASS'
                            and not (isinstance(row['object'],dict)
                                     and row['object'].get('association')=='v1_log_dns')]
            elif not s.parents and s.impact_namespace in ('info-center.loghost','ntp-service.unicast-server'):
                # A further destination cannot invalidate a different destination's
                # verified existence, nor repair a different unprotected association.
                affected = [row for row in self.rows if not row['lines']]
            else:
                affected = [row for row in self.rows if not s.parents or s.parents[-1] in row['lines']]
            for row in affected:
                self.rows.remove(row)
            self.error('Directive non résolue dans la portée de la propriété', [s.line, *s.parents])
        errors = [e for e in self.errors if e['check_id'] == cid]
        if not self.rows and not errors:
            self.add('NOT_APPLICABLE', 'Inventaire applicable vide')
        status = aggregate({row['status'] for row in self.rows}, self.current['quantifier'], bool(errors))
        if status is None:
            return None
        reasons = dict.fromkeys(o['explanation'] for o in self.rows if o['status'] == status)
        return dict(check_id=cid, title=self.current['scope'], status=status,
                    requirement=self.current['requirement'], reason=' '.join(reasons),
                    applicability='APPLICABLE' if any(o['status'] != 'NOT_APPLICABLE' for o in self.rows)
                                  else 'NOT_APPLICABLE',
                    recommendation=self.current['recommendation'], references=self.current['references'],
                    aggregation_logic=self.current['quantifier'], objects=self.rows,
                    evidence=[self.evidence(line)
                              for line in sorted({line for row in self.rows for line in row['lines']})
                              if line in self.r.anchors])
