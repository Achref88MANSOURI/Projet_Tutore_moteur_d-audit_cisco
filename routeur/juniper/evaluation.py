"""Shared evidence-aware predicates over normalized facts, never raw CLI."""
from dataclasses import dataclass
from copy import copy
import re
from audit.models import AuditStatus, Evidence
from .models import BusinessContext
from .normalize import trusted
from .privacy import alias


@dataclass(frozen=True)
class Decision:
    status: str
    reason: str
    applicability: str = 'APPLICABLE'
    missing: tuple[str,...] = ()


def result(value, reason, *, missing=()):
    return Decision('PASS' if value is True else 'FAIL' if value is False else 'NEEDS_REVIEW',reason,
                    'APPLICABLE' if value is not None else 'APPLICABILITY_UNKNOWN',tuple(missing))


def universal(decisions, *, complete=False, reason='All applicable objects must satisfy the requirement'):
    decisions=list(decisions)
    if any(d.status=='FAIL' for d in decisions):return Decision('FAIL',reason)
    if not complete or any(d.status=='NEEDS_REVIEW' for d in decisions):return Decision('NEEDS_REVIEW',reason,missing=('complete object inventory and effective parameters',))
    applicable=[d for d in decisions if d.status!='NOT_APPLICABLE']
    if not applicable:return Decision('NOT_APPLICABLE','Qualified complete scope has no applicable objects','NOT_APPLICABLE')
    return Decision('PASS',reason)


class View:
    def __init__(self,document,context=None,observations=(),base=(),evidence=None):
        self.document=document
        self.context=BusinessContext() if context is None else BusinessContext.model_validate(context)
        aliases={}
        def account_alias(value):
            return value if re.fullmatch(r'user-[a-f0-9]{24}',value) else alias(value,'user')
        if self.context.automation_accounts is not None:aliases['automation_accounts']=tuple(account_alias(v) for v in self.context.automation_accounts)
        if self.context.emergency_account is not None:aliases['emergency_account']=account_alias(self.context.emergency_account)
        if aliases:self.context=self.context.model_copy(update=aliases)
        self.observations=observations
        self.base=tuple(base)
        self.evidence=[] if evidence is None else evidence
        self.used_observations=set()
        self._trusted=trusted(document)
        self._evidence_indices={item.json_pointer for item in self.evidence}
        self._evidence_limit=None
        self._prefix_index={}
        for index, fact in enumerate(document.facts):
            if fact.active:
                for length in range(len(fact.path)+1):
                    self._prefix_index.setdefault(fact.path[:length], []).append(index)
        self._public_paths={}

    def for_control(self):
        """Use the verified audit snapshot with fresh evidence for one control."""
        view=copy(self)
        view.evidence=[]
        view._evidence_indices=set()
        view.used_observations=set()
        view._evidence_limit=64
        return view

    def covered(self,*prefix):
        prefix=self.base+tuple(prefix)
        if '*' in prefix:prefix=prefix[:prefix.index('*')]
        return self._trusted and self.document.covered(*prefix)

    def facts(self,*prefix):
        prefix=self.base+tuple(prefix)
        start=prefix.index('*') if '*' in prefix else len(prefix)
        candidates=self._prefix_index.get(prefix[:start], ())
        found=[]
        for i in candidates:
            fact=self.document.facts[i]
            if start<len(prefix) and (len(fact.path)<len(prefix) or
                                      any(a!='*' and a!=b for a,b in zip(prefix[start:],fact.path[start:]))):
                continue
            found.append(fact)
            if self._evidence_limit is not None and len(self.evidence)>=self._evidence_limit:
                continue
            pointer=f'/facts/{i}/path'
            if pointer in self._evidence_indices:
                continue
            if i not in self._public_paths:
                policy=self.document._export_policy
                path=policy.path(fact.path, fact.literal_positions, credential=bool(fact.secret_kind)) if policy else fact.path
                self._public_paths[i]=' '.join(path)
            self.evidence.append(Evidence(json_pointer=pointer,observed_value=self._public_paths[i]))
            self._evidence_indices.add(pointer)
        return tuple(found)

    def values(self,*prefix):
        return tuple(f.path[len(self.base)+len(prefix):] for f in self.facts(*prefix))

    def children(self,*prefix):
        offset=len(self.base)+len(prefix)
        return tuple(dict.fromkeys(f.path[offset] for f in self.facts(*prefix) if len(f.path)>offset))

    def has(self,*prefix):
        if not self._trusted:return None
        if self.facts(*prefix):
            # A matching statement in a domain with unresolved transformations
            # cannot establish its effective state.
            target=self.base+tuple(prefix)
            if any(target[:len(i.scope)]==i.scope or i.scope[:len(target)]==target for i in self.document.issues):return None
            return True
        return False if self.covered(*prefix) else None

    def present(self,*prefix):return result(self.has(*prefix),'Required effective configuration statement',missing=('effective '+ '/'.join(prefix),))

    def absent(self,*prefix):
        value=self.has(*prefix)
        return result(None if value is None else not value,'Prohibited configuration must be absent from qualified complete scope',missing=('complete '+ '/'.join(prefix),))

    def scalar(self,*prefix):
        rows=self.values(*prefix)
        if not self._trusted or self.has(*prefix) is not True:return None
        values={r[0] for r in rows if len(r)==1}
        return next(iter(values)) if len(values)==1 else None

    def numeric(self,prefix,*,minimum=None,maximum=None):
        value=self.scalar(*prefix)
        if value is None:return result(None,'Effective numeric value is not established',missing=('/'.join(prefix),))
        try:number=int(value)
        except (ValueError,TypeError):return result(None,'Unsupported numeric value',missing=('/'.join(prefix),))
        return result((minimum is None or number>=minimum) and (maximum is None or number<=maximum),'Configured numeric bound')

    def optional(self,prefix,evaluator):
        exists=self.has(*prefix)
        if exists is False:return Decision('NOT_APPLICABLE','Optional feature is proven absent in complete committed configuration','NOT_APPLICABLE')
        if exists is None:return Decision('NEEDS_REVIEW','Optional feature applicability is unknown','APPLICABILITY_UNKNOWN',('/'.join(prefix),))
        return evaluator()

    def universal(self,prefix,evaluator):
        return universal((evaluator(key) for key in self.children(*prefix)),complete=self.covered(*prefix))

    def in_scope(self,*prefix):
        view=copy(self)
        view.base=self.base+tuple(prefix)
        return view

    def configuration_scopes(self,*target):
        scopes=[()]
        for logical in self.children('logical-systems'):
            scopes.append(('logical-systems',logical))
        for scope in list(scopes):
            scoped=self.in_scope(*scope)
            scopes.extend(scope+('routing-instances',name) for name in scoped.children('routing-instances'))
        views=(self.in_scope(*scope) for scope in scopes)
        return tuple(view for view in views if view.facts(*target))

    def qualified_platform(self):
        """An observation qualifies platform metadata; it never overwrites config."""
        if not self._trusted:return None,None
        model=self.document.platform;version=self.document.software_version
        versions=set();models=set()
        for observation in self.observations:
            if observation.command!='show version':continue
            self.used_observations.add(observation.capture_id)
            if observation.identity=='CONFLICT':return None,None
            if observation.command=='show version' and observation.status=='SUCCESS' and observation.exhaustive and observation.identity=='MATCHED':
                if observation.fields.get('software_version'):versions.add(observation.fields['software_version'])
                if observation.fields.get('model'):models.add(observation.fields['model'].lower())
        if len(versions)>1 or len(models)>1:return None,None
        if versions:
            observed=next(iter(versions))
            if version and observed!=version:return None,None
            version=observed
        if models:
            observed=next(iter(models))
            if model and observed!=model.lower():return None,None
            model=observed
        return (model.lower() if model else None),version

    def certificate_proof(self,certificate_id):
        approved=self.context.approved_ca_fingerprints
        if approved is None:return None
        approved={s.replace(':','').lower() for s in approved}
        candidates=[o for o in self.observations if o.command=='certificate-chain-pem' and o.identity=='MATCHED' and o.status=='SUCCESS' and o.fields.get('certificate_id')==certificate_id]
        if not candidates:return None
        self.used_observations.update(o.capture_id for o in candidates)
        if len({o.fields.get('leaf_fingerprint') for o in candidates})>1:return None
        if any(o.fields.get('valid_at_capture') is None for o in candidates):return None
        return all(o.fields.get('chain_signatures_valid') is True and o.fields.get('valid_at_capture') is True and o.fields.get('root_fingerprint') in approved and not o.fields.get('self_signed') for o in candidates)

    def qualified_pki_binding(self,certificate_id):
        chains=[o for o in self.observations if o.command=='certificate-chain-pem' and o.identity=='MATCHED' and o.status=='SUCCESS' and o.fields.get('certificate_id')==certificate_id]
        stores=[o for o in self.observations if o.command=='show security pki local-certificate detail' and o.identity=='MATCHED' and o.status in ('SUCCESS','PARTIAL')]
        if not chains or len({(c.fields.get('leaf_fingerprint'),c.captured_at) for c in chains})!=1:return None
        chain=chains[0]
        if not chain.captured_at:return None
        rows=[(store,row) for store in stores for row in store.fields.get('certificates',[]) if row['certificate_id']==certificate_id]
        if not rows:return None
        expected={'sha256':chain.fields.get('leaf_fingerprint'),'sha1':chain.fields.get('leaf_fingerprint_sha1')}
        for store,row in rows:
            if chain.captured_at!=store.captured_at:return None
            known={k:v for k,v in row['fingerprints'].items() if k in expected}
            if not known or any(expected[k]!=v for k,v in known.items()):return None
        self.used_observations.update(o.capture_id for o in chains)
        self.used_observations.update(store.capture_id for store,_ in rows)
        return True

    def ca_profile_proof(self,profile):
        approved=self.context.approved_ca_fingerprints
        if approved is None:return None
        approved={s.replace(':','').lower() for s in approved}
        chains=[c for c in self.observations if c.command=='certificate-chain-pem' and c.identity=='MATCHED' and c.status=='SUCCESS' and c.fields.get('valid_at_capture') is True]
        stores=[s for s in self.observations if s.command=='show security pki ca-certificate detail' and s.identity=='MATCHED' and s.status in ('SUCCESS','PARTIAL')]
        rows=[(store,row) for store in stores for row in store.fields.get('certificates',[]) if row.get('ca_profile')==profile]
        if not chains or not rows:return None
        matches=[]
        for chain in chains:
            expected={'sha256':chain.fields.get('root_fingerprint'),'sha1':chain.fields.get('root_fingerprint_sha1')}
            if not chain.captured_at:continue
            if all(chain.captured_at==store.captured_at and bool({k:v for k,v in row['fingerprints'].items() if k in expected}) and all(expected[k]==v for k,v in row['fingerprints'].items() if k in expected) for store,row in rows):matches.append(chain)
        if not matches or len({c.fields.get('root_fingerprint') for c in matches})!=1:return None
        self.used_observations.update(c.capture_id for c in matches)
        self.used_observations.update(s.capture_id for s,_ in rows)
        return matches[0].fields.get('root_fingerprint') in approved
