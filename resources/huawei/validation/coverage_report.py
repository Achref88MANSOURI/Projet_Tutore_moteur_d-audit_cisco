"""Measure only recognition on the supplied corpus, not the VRP language."""
from collections import Counter
from huawei.catalog import RULES

def summarize_corpus(documents):
    counts=Counter(); signatures=Counter(); facts=Counter(); issues=Counter(); total=0
    for doc in documents:
        total+=1
        counts.update(s.status for s in doc.parsed.statements)
        signatures.update(s.command for s in doc.parsed.statements if s.status=='recognized')
        facts.update(f.state for f in doc.facts)
        issues.update(i.partition(':')[0] for i in doc.issues)
    catalog={r.id for r in RULES}
    return {'documents':total,'line_status':dict(counts),'fact_states':dict(facts),
            'issues':dict(issues),'implemented_signatures':len(catalog),
            'observed_signatures':len(signatures),'unexercised_signatures':sorted(catalog-set(signatures)),
            'signature_occurrences':dict(sorted(signatures.items())),
            'vrp_total_signatures':None,'global_vrp_coverage':None}
