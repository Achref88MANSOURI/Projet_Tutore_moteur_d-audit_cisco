"""Resolve V1 object identity and relations from normalized Huawei facts."""
from collections import defaultdict

from .normalize import interface_identity


class Unresolved(ValueError):
    def __init__(self, reason, *, fields=()):
        super().__init__(reason)
        self.fields = tuple(fields)


class FactIndex:
    def __init__(self, configuration):
        self.index = defaultdict(list)
        self.children = defaultdict(list)
        self.scoped = defaultdict(list)
        self.by_line = {}
        self.anchors = {}
        self.interfaces = defaultdict(list)
        self.uncertain_children = defaultdict(list)
        self.lines = set()
        for statement in configuration.parsed.statements:
            if statement.marker or statement.status not in ('recognized', 'structure', 'metadata'):
                for parent in statement.parents:
                    self.uncertain_children[parent].append(statement.line)
        for fact in configuration.facts:
            if not fact.key.endswith('_reference'):
                for line in fact.lines:
                    self.anchors[line] = fact
            self.index[fact.key].append(fact)
            self.children[fact.scope].append(fact)
            self.scoped[(fact.scope, fact.key)].append(fact)
            if fact.key == 'interface':
                for line in fact.lines:
                    self.by_line[line] = fact
                self.interfaces[interface_identity(fact.value['name'])].append(fact)

    def find(self, keys, scope=None, **fields):
        result = []
        for key in keys.split():
            candidates = self.index[key] if scope is None else self.scoped[(scope, key)]
            for fact in candidates:
                args = fact.value if isinstance(fact.value, dict) else {}
                if all(args.get(field) == value for field, value in fields.items()):
                    result.append(fact)
        return result

    def note(self, facts):
        for fact in facts:
            self.lines.update(fact.scope)
            self.lines.update(fact.lines)
        if any(fact.state != 'declared' for fact in facts):
            raise Unresolved('DECLARATION_UNRESOLVED')

    def one(self, facts, reason='DECLARATION_MISSING_OR_AMBIGUOUS'):
        self.note(facts)
        if len(facts) != 1:
            raise Unresolved(reason)
        return facts[0]

    def get(self, keys, scope=None, field=None, **selector):
        try:
            fact = self.one(self.find(keys, scope, **selector))
        except Unresolved as error:
            raise Unresolved(str(error), fields=keys.split()) from None
        return self.field(fact, field)

    @staticmethod
    def field(fact, field):
        if field is None:
            return fact.value
        if isinstance(fact.value, dict) and field in fact.value:
            return fact.value[field]
        raise Unresolved('DECLARATION_FIELD_MISSING', fields=(f'{fact.key}.{field}',))

    def scope(self, keys, scope=(), **fields):
        try:
            fact = self.one(self.find(keys, scope, **fields), 'OBJECT_MISSING_OR_AMBIGUOUS')
        except Unresolved as error:
            raise Unresolved(str(error), fields=keys.split()) from None
        return (*fact.scope, fact.lines[0])

    def interface(self, name):
        return (self.one(self.interfaces[name], 'INTERFACE_MISSING_OR_AMBIGUOUS').lines[0],)

    def line(self, kind, number):
        if kind == 'con' and number == 0:
            return self.scope('console', index=number)
        if kind != 'vty':
            raise Unresolved('LINE_TYPE_OUTSIDE_CONTROL')
        facts = [fact for fact in self.find('vty', ()) if fact.value['first'] <= number <= fact.value['last']]
        return (self.one(facts, 'LINE_RANGE_MISSING_OR_OVERLAPS').lines[0],)

    def acl(self, acl_id, kind):
        if type(acl_id) is not int or not (3000 if kind == 'advanced' else 2000) <= acl_id <= (3999 if kind == 'advanced' else 2999):
            raise Unresolved('ACL_FAMILY_NOT_QUALIFIED')
        scope = self.scope('v1_acl6' if kind == 'ipv6' else 'acl', id=acl_id)
        self.require_known_children(scope)
        rules = {'basic': {'acl_rule', 'acl_any'},
                 'advanced': {'v1_acl_advanced_source', 'v1_acl_advanced_pair', 'v1_acl_advanced_any'},
                 'ipv6': {'v1_acl6_rule'}}[kind]
        facts = self.children[scope]
        self.note(facts)
        numbers = [fact.value.get('id') for fact in facts if isinstance(fact.value, dict)]
        explicit = [number for number in numbers if number is not None]
        if (not facts or any(fact.key not in rules for fact in facts)
                or len(explicit) != len(set(explicit))):
            raise Unresolved('ACL_EMPTY_AMBIGUOUS_OR_UNSUPPORTED')
        return acl_id

    def require_known_children(self, scope):
        if self.uncertain_children[scope[-1]]:
            self.lines.update(self.uncertain_children[scope[-1]])
            raise Unresolved('OBJECT_CHILDREN_UNQUALIFIED')

    def traffic_path(self, scope):
        name = self.get('v1_traffic_in', scope, 'name')
        definition = self.one(self.find('v1_traffic_shared traffic_policy', (), name=name),
                              'OBJECT_MISSING_OR_AMBIGUOUS')
        policy = (definition.lines[0],)
        self.require_known_children(policy)
        share = self.find('v1_traffic_share_on traffic_share_undo', policy)
        self.note(share)
        if (any(f.key == 'traffic_share_undo' for f in share)
                or (definition.key != 'v1_traffic_shared' and not any(f.key == 'v1_traffic_share_on' for f in share))):
            raise Unresolved('TRAFFIC_POLICY_MODE_UNQUALIFIED')
        pair = self.get('traffic_classifier_binding v1_traffic_pair', policy)
        classifier = self.scope('v1_traffic_class', name=pair['classifier'])
        self.require_known_children(classifier)
        self.scope('traffic_behavior', name=pair['name'])
        acl = self.acl(self.get('v1_traffic_class_acl', classifier, 'id'), 'advanced')
        return {'policy_name': name, 'classifier': pair['classifier'], 'behavior': pair['name'], 'acl_id': acl}

    def ipv6_header_action(self, key, scope, code):
        for view, context in ((key + '_local', scope), (key, ())):
            facts = self.find(view, context)
            self.note(facts)
            actions = {f.value['action'] for f in facts if f.value['code'] in ('all', code)}
            if len(actions) > 1:
                raise Unresolved('EXTENSION_HEADER_CONFLICT')
            if actions:
                return actions.pop()
        raise Unresolved('EXTENSION_HEADER_DECISION_UNKNOWN')

    def netconf_paths(self):
        for port, keys in ((22, 'snetconf v1_netconf_ssh'), (830, 'v1_netconf_port')):
            for fact in self.find(keys):
                value = fact.value if isinstance(fact.value, dict) else {}
                yield port, value.get('family', 'unspecified'), fact
