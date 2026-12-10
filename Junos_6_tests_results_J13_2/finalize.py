"""Consolidate observed campaign, integrity, mutation and JUnit results."""
from collections import Counter
import ast
import csv
import hashlib
import json
from pathlib import Path
from xml.etree import ElementTree as ET

OUT=Path(__file__).resolve().parent
ROOT=OUT.parent


def read(name):return json.loads((OUT/name).read_text(encoding='utf-8'))
def write(name,value):(OUT/name).write_text(json.dumps(value,ensure_ascii=False,indent=2)+'\n',encoding='utf-8')


def junit(path):
    root=ET.parse(path).getroot();cases={}
    for case in root.iter('testcase'):
        key=case.attrib['classname']+'::'+case.attrib['name']
        cases[key]='ERROR' if case.find('error') is not None else 'FAIL' if case.find('failure') is not None else 'SKIP' if case.find('skipped') is not None else 'PASS'
    return cases,sum(float(s.get('time',0)) for s in root.iter('testsuite'))


def main():
    before,bt=junit(OUT/'baseline/baseline_tests.xml')
    after,at=junit(OUT/'final_tests.xml')
    migrations={
        'tests.test_juniper_audit_independent::test_telnet_absence_requires_a_qualified_default_and_disable_satisfies_rule':
        'tests.test_juniper_audit_independent::test_telnet_static_procedure_requires_no_active_directive'}
    mapped={migrations.get(k,k):v for k,v in before.items()}
    missing=sorted(mapped.keys()-after.keys())
    changed={k:[v,after[k]] for k,v in mapped.items() if k in after and v!=after[k]}
    new_failures=[k for k,v in after.items() if v in ('ERROR','FAIL') and mapped.get(k)!=v]
    assert not missing and not changed and not new_failures,'New regression; do not finalize complete'
    frozen=read('tested_sources.json')
    assert all(hashlib.sha256((ROOT/p).read_bytes()).hexdigest()==digest for p,digest in frozen.items()),'Sources changed after freeze'
    mutants=read('mutations.json')
    assert len(mutants)==7 and all(r['killed'] for r in mutants)
    integrity=read('integrity_report.json')
    assert all(r['unchanged'] for r in integrity.values())
    rows=list(csv.DictReader((OUT/'cisco_comparison.csv').open(encoding='utf-8-sig')))
    assert len(rows)==528 and all(r['reference_status']==r['observed_status'] and r['reference_applicability']==r['observed_applicability'] for r in rows)
    log_bytes=(OUT/'cisco_comparison.log').read_bytes()
    cisco_log=log_bytes.decode('utf-16' if log_bytes[:2] in (b'\xff\xfe',b'\xfe\xff') else 'utf-8-sig')
    assert cisco_log.count('NTP True normalized True')==6
    summary=read('summary.json')
    assert summary['after']['matches']==85 and summary['after']['lab06_secret_occurrences']==0
    assert summary['after']['legitimate_reviews']==2
    assert sum(r['pairs'] for r in read('public_api_parity.json'))==1068
    for name in ('FIXES_REPORT.md','SEMANTIC_PARITY_REPORT.md','SECURITY_VALIDATION.md'):
        assert (OUT/name).is_file()
    for path in [ROOT/p for p in frozen]+list(OUT.glob('*.py')):
        ast.parse(path.read_text(encoding='utf-8-sig'),filename=str(path))
    result={'baseline_counts':dict(Counter(before.values())),'final_counts':dict(Counter(after.values())),
            'baseline_cases':len(before),'final_cases':len(after),'baseline_seconds':bt,'final_seconds':at,
            'identity_migrations':migrations,'original_outcome_changes':changed,'missing_original_cases':missing,
            'new_failures':new_failures,'new_cases':sorted(after.keys()-mapped.keys()),
            'preexisting_failures':sorted(k for k,v in after.items() if v=='FAIL'),
            'final_juniper_cases':sum('test_juniper' in k for k in after),
            'cisco_pairs':528,'cisco_differences':0,'cisco_normalized_and_ntp_all_six_equal':True,
            'j13_2_mutations_killed':7,'historical_mutations_killed':5,
            'source_freeze_verified':True,
            'expectation_migrations':'Three old static service tests corrected with normative citations; scenario diagnostic totals migrated explicitly; corpus oracles untouched'}
    write('non_regression.json',result)
    summary.update(status='J13_2_CONSOLIDATION_COMPLETE',tests=result,
        boundaries=['85 expectations cover 18 controls, not exhaustive validation of 148 automated controls',
                    'No historical MX/vMX commit check or complete 18.3 XML schema qualification',
                    'NTP boot-time positive path remains partially automated; legitimate reviews preserved',
                    'Static service compliance does not establish runtime listener state',
                    'No real visual check; HTTP and actual-page JavaScript flow tested'])
    write('summary.json',summary)
    bc=result['baseline_counts'];ac=result['final_counts']
    report=f'''# J13.2 — non-régression

Référence réelle avant correction : **{bc['PASS']} passed, {bc['FAIL']} failed,
{bc['SKIP']} skipped**, {len(before)} cas, {bt:.2f} s, sur copie des sources HEAD
1712ffc7. La référence historique J12 690/10/5 ne remplace pas cette mesure.

État final : **{ac['PASS']} passed, {ac['FAIL']} failed, {ac['SKIP']} skipped**,
{len(after)} cas, {at:.2f} s. Les {result['final_juniper_cases']} cas Juniper sont
réussis dans cette suite. Aucun nouvel échec, aucun cas initial perdu.
Les dix échecs ont exactement les identités préexistantes (non_regression.json).

Comparaison par identité avec un renommage déclaré du test Telnet. Les trois
attentes de portée statique et les compteurs diagnostiques des scénarios ont
été corrigés ouvertement, avec justification dans FIXES_REPORT.md. Les attentes
du corpus indépendant J13.1 restent intactes. Les résultats verts ne prouvent
donc pas une identité de toutes les assertions anciennes : ils prouvent la
non-régression sous le contrat corrigé et les migrations normatives documentées.

Les 528 couples verdict/applicabilité des LAB Cisco A–F, leurs normalisations et
diagnostics NTP sont identiques. Les 1 246 couples des sept transactions des six
scénarios Juniper historiques sont comparés; seules les transitions services
statiques et messages documentées sont autorisées. Les 1 068 couples des six LAB
indépendants concordent entre staging et transaction publique.

Sept mutants J13.2 et cinq mutants historiques détectés en mémoire. Les nouveaux
tests couvrent masquage, XML, services, Syslog, BGP, complétude et qualification.
338 cas Juniper ont passé lors du contrôle intermédiaire; les 70 cas de
consolidation ont passé après le dernier durcissement, puis la suite complète
ci-dessus couvre toutes les sources figées. Ne pas additionner ces exécutions.

Commande valide depuis routeur :
`..\\.venv\\Scripts\\python.exe -m pytest -q tests --tb=short --basetemp=../tmp/j132-final-freeze --junitxml=../Junos_6_tests_results_J13_2/final_tests.xml`.
La collecte sans cible échoue sur deux overlays historiques, résultat initial
séparément archivé; elle n'est pas présentée comme une suite réussie.

Deux démarrages complets intermédiaires ont été interrompus lorsque des correctifs
supplémentaires de confidentialité ont imposé de retirer le gel. Ils ne servent
pas de preuve de validation. Le rapport final porte uniquement sur final_tests.xml
achevé et les empreintes tested_sources.json vérifiées.
'''
    (OUT/'NON_REGRESSION_REPORT.md').write_text(report,encoding='utf-8')
    main_report=f'''# J13.2 — validation finale

**J13_2_CONSOLIDATION_COMPLETE** — corrections et validation demandées achevées
dans le workspace, sans commit/push. Cette clôture ne constitue pas une
certification exhaustive des 148 contrôles automatisés.

| Indicateur | J13.1 reproduit | Après correction |
|---|---:|---:|
| Parsing, méthode initiale | 81/92 | 81/92 |
| Normalisation, méthode initiale | 86/92 | 86/92 |
| Normalisation avec paramètres BGP matérialisés, mêmes unités | non produits | 92/92 |
| Verdicts concordants ciblés | 74/85 | 85/85 |
| Concordances sans anomalie de raisonnement identifiée | 73/85 | 85/85 |
| Faux PASS / faux FAIL sur les 85 annotations | 0 / 1 | 0 / 0 |
| NEEDS_REVIEW inattendus statiques | 10 | 0 |
| NEEDS_REVIEW légitimes 6.7.3 | 2 | 2 |
| Occurrences résiduelles du credential LAB-06, vrai DTO | 21 | 0 |

Les six LAB donnent respectivement **14/14, 17/17, 14/14, 11/11, 12/12, 17/17**.
Le parsing conserve ses onze inconnus avant résolution; les trois labels de
communautés restent non comparables. Les dénominateurs n'ont pas été gonflés.
Les 983 résultats hors annotations ne sont pas inclus dans le score d'exactitude.

Les causes J13-001/002/003 sont corrigées : protection transversale/HMAC après
qualification interne; projection XML bornée avec provenance native; procédures
statiques Telnet/FTP, étendues à Finger. Les défauts systémiques reproduits sur
Syslog, filtres XML, réponses XML rejetées et faux défaut usine messages ont aussi
une correction et des tests. D1 projette seulement les équivalences communes
démontrées; D2 mutualise BGP; D3 reste partiellement automatisé faute de preuve de
boot; D4 qualifie sélecteurs et destinations. Détails dans FIXES_REPORT.md.

Deux triplets SET/hiérarchique/XML ont les mêmes faits/états, paramètres effectifs
et 178 couples verdict/applicabilité, avec preuves valides. Les lignes et chemins
natifs restent propres au format. SEMANTIC_PARITY_REPORT.md délimite ce résultat.

La confidentialité est vérifiée sur Python, HTTP/worker/dashboard DTO, CLI,
normalisation JSON, HTML et contenu des ZIP. Le probe mesure le vrai DTO avant
écriture, sans masquage supplémentaire; SECURITY_VALIDATION.md décrit les alias,
marqueurs, mots structurels et limites de reproductibilité.

Suite finale : **{ac['PASS']} passed, {ac['FAIL']} échecs préexistants, {ac['SKIP']}
skipped**; {result['final_juniper_cases']} cas Juniper réussis. Référence réelle
701/10/5, comparaison par identité et renommage déclaré : aucun nouvel échec.
528 couples Cisco et leurs normalisations/diagnostics inchangés. Douze mutants
détectés (sept nouveaux, cinq historiques), 1 246 couples des scénarios Juniper
historiques comparés et 1 068 couples staging/API des six LAB concordants.
NON_REGRESSION_REPORT.md documente les migrations normatives des anciens tests.

Fichiers de production : juniper/privacy.py, projection.py, semantics.py,
common_projection.py nouveaux; models.py, normalize.py, evaluation.py, audit.py,
operation.py, parser.py, rules.py, catalog.py adaptés. Tests : deux fichiers
nouveaux, un script de mutations; deux fichiers anciens alignés sur la portée
statique documentée. RouterContractV1, Cisco, proxy, Huawei et Nokia ne sont pas
modifiés. Le corpus original (21 empreintes), les six empreintes historiques
principales et les 125 fichiers J13.1 comparés à HEAD/checkout sont conservés.

Limites : pas de commit check ni équipement réel, pas de qualification exhaustive
du schéma MX/vMX 18.3R1.9 ni de toutes les variantes XML/YANG. Les documents actuels
ne lèvent pas la contradiction historique FTP sur l'écoute effective; les PASS
statiques ne prouvent pas un port fermé. Aucun adaptateur brut qualifié ne prouve
DNS et joignabilité OOB au démarrage; les deux revues 6.7.3 sont conservées. La
réception effective des logs et la topologie ne sont pas déduites d'une directive.
Pas de contrôle visuel réel, selon le choix utilisateur; JavaScript réel et HTTP
testés. Références officielles et pages CIS dans normative_review.md et
xml_scope_review.md. Aucun nouveau blocage externe n'empêche le périmètre réalisé.

## Reproduction

Depuis la racine :

```powershell
.\\.venv\\Scripts\\python.exe Junos_6_tests_results_J13_2/run_validation.py
.\\.venv\\Scripts\\python.exe Junos_6_tests_results_J13_2/compare_scenarios.py
.\\.venv\\Scripts\\python.exe Junos_6_tests_results_J13_2/verify_cisco.py
cd routeur
..\\.venv\\Scripts\\python.exe -m pytest -q tests --tb=short --basetemp=../tmp/j132-replay --junitxml=../Junos_6_tests_results_J13_2/final_tests.xml
..\\.venv\\Scripts\\python.exe tests/juniper_consolidation_mutations.py
..\\.venv\\Scripts\\python.exe tests/juniper_mutations.py
cd ..
.\\.venv\\Scripts\\python.exe Junos_6_tests_results_J13_2/verify_artifacts.py
.\\.venv\\Scripts\\python.exe Junos_6_tests_results_J13_2/finalize.py
```

Le comparateur Cisco existant requiert les références locales Downloads; la
référence de tests initiale est figée sous tmp/j132-baseline/source. Les scripts
refusent une nouvelle régression au lieu de réécrire les oracles. Les durées sont
des observations ponctuelles, pas un benchmark statistique.
'''
    (OUT/'VALIDATION_REPORT.md').write_text(main_report,encoding='utf-8')
    print(summary['status'],ac,'original outcome changes',len(changed))


if __name__=='__main__':main()
