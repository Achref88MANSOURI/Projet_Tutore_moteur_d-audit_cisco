"""Reusable Junos effective BGP parameters, independent of CIS decisions.

The accessor supplies trust, scoped coverage and provenance. This layer only
resolves neighbor > group > protocol and explicit AS fallback, never topology.
"""


def first_scalar(view, paths):
    for label, path in paths:
        state=view.has(*path)
        if state is not False:
            return view.scalar(*path) if state is True else None, state, label
    return None,False,None


def first_presence(view, paths, *, credential=False):
    for label,path in paths:
        state=view.has(*path)
        if state is not False:
            return (view.has(*path,'[configured]') if credential and state is True else state),label
    return False,None


def bgp_peers(scope):
    protocol=('protocols','bgp'); rows=[]
    for group in scope.children(*protocol,'group'):
        gp=(*protocol,'group',group)
        for address in scope.children(*gp,'neighbor'):
            peer=(*gp,'neighbor',address)
            hierarchy=(('neighbor',peer),('group',gp),('protocol',protocol))
            scalar=lambda key: first_scalar(scope,[(label,(*p,*key)) for label,p in hierarchy])
            presence=lambda key,credential=False: first_presence(scope,[(label,(*p,*key)) for label,p in hierarchy],credential=credential)
            kind,kind_state,_=scalar(('type',))
            remote,remote_state,remote_source=scalar(('peer-as',))
            local,local_state,local_source=first_scalar(scope,[(label,(*p,'local-as')) for label,p in hierarchy]+[('routing-options',('routing-options','autonomous-system'))])
            if kind_state is False and remote_state is True and local_state is True and remote and local:
                kind='internal' if remote==local else 'external'
            key,key_source=presence(('authentication-key',),True)
            ipsec,ipsec_source=presence(('ipsec-sa',))
            multi,multi_source=presence(('multihop',))
            ttl,ttl_state,ttl_source=scalar(('multihop','ttl'))
            disables=[scope.has(*p,'disable') for _,p in hierarchy]
            disabled=True if True in disables else None if None in disables else False
            rows.append({'scope':list(scope.base),'group':group,'address':address,'type':kind,
                'local_as':local,'remote_as':remote,'local_as_source':local_source,'remote_as_source':remote_source,
                'authentication_key_present':key,'authentication_key_source':key_source,
                'ipsec_sa_present':ipsec,'ipsec_sa_source':ipsec_source,'multihop':multi,
                'multihop_source':multi_source,'ttl':ttl,'ttl_source':ttl_source,'disabled':disabled,
                'resolution':'RESOLVED' if scope.covered(*peer) and all(v is not None for v in (key,multi,disabled)) else 'UNRESOLVED',
                'evidence_pointers':[e.json_pointer for e in scope.evidence]})
    return tuple(rows)


def materialize_bgp(document):
    from .evaluation import View
    view=View(document)
    scopes=view.configuration_scopes('protocols','bgp')
    return tuple(row for scope in scopes for row in bgp_peers(scope))
