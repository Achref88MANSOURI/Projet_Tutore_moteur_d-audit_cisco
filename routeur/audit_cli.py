"""Explicit benchmark selection for local raw-configuration assessment.

No device access, no supplementary SHOW and no serialization of private facts.
"""
import argparse
from html import escape
import json
from pathlib import Path
import re
from tempfile import TemporaryDirectory
from zipfile import ZIP_DEFLATED, ZipFile
from cis_operation import analyze
from audit.catalog.xe17_loader import BENCHMARK_ID, LEGACY_ID, BenchmarkMismatch
from juniper import BENCHMARK_ID as JUNIPER_ID
from nokia.catalogue import BENCHMARK_ID as NOKIA_ID
from nokia.core import ConfigError as NokiaInputError
from huawei.audit_v1.catalogue import BENCHMARK_ID as HUAWEI_ID, BENCHMARK_IDS as HUAWEI_HISTORY
from huawei.audit_v2 import InputError as HuaweiInputError
from huawei.audit_v2.catalogue import ID as HUAWEI_V2

HUAWEI_IDS = (*HUAWEI_HISTORY, HUAWEI_V2)


def _finding_html(finding):
    technical = finding.get('technical_result')
    status = finding['status']
    technical_na = (status == 'NEEDS_REVIEW' and technical
                    and technical['status'] == technical['applicability'] == 'NOT_APPLICABLE')
    summary = ('Technique NOT_APPLICABLE · CIS officiel NEEDS_REVIEW' if technical_na else status)
    body = []
    show_reason = finding['reason'] and (not technical_na or finding.get('review_reason'))
    if show_reason:
        body.append(f"<p>{escape(finding['reason'])}</p>")
    if 'aggregation_logic' in finding and finding.get('aggregation_logic') in ('exists','global','all'):
        body.append(f"<p>{escape(finding['requirement'])}</p>")
        for row in finding['objects']:
            body.append('<h3>' + escape(str(row['object'])) + ' · ' + row['status'] + '</h3>')
            body.append('<p>' + escape(row['explanation']) + '</p>')
            for key, label in [('observed','Observation'),('expected','Attendu'),('origin','Origine'),
                               ('lines','Lignes'),('resolution','Résolution'),('missing_external','Contexte requis')]:
                if row[key] is not None and row[key] != []:
                    value = json.dumps(row[key],ensure_ascii=False)
                    body.append(f'<div><strong>{label}</strong> {escape(value)}</div>')
        body.append('<h3>Recommandation</h3><p>' + escape(finding['recommendation']) + '</p>')
    if revision := finding.get('revision'):
        body.append(f"<h3>Exigence évaluée</h3><p>{escape(finding['requirement'])}</p>")
        body.append(f"<p>{escape(revision['boundary'])}</p>")
    if technical:
        body.append('<h3>Constat technique</h3><p>' + escape(' · '.join(
            technical[key] for key in ('status', 'scope', 'applicability', 'source'))) + '</p>')
        if technical['reason'] != finding['reason'] or not show_reason:
            body.append(f"<p>{escape(technical['reason'])}</p>")
        if technical['limitations']:
            body.append('<ul>' + ''.join(f'<li>{escape(limit)}</li>' for limit in technical['limitations']) + '</ul>')
    elif finding.get('technical_observation') and finding['technical_observation'] != finding['reason']:
        body.append(f"<p>{escape(finding['technical_observation'])}</p>")
    evidence = finding['evidence'] + (technical['evidence'] if technical else [])
    proofs = dict.fromkeys(
        (item['json_pointer'], json.dumps(item['observed_value'], ensure_ascii=False)) for item in evidence)
    if proofs:
        body.append('<h3>Preuves de configuration</h3><dl>' + ''.join(
            f'<dt><code>{escape(pointer)}</code></dt><dd>{escape(value)}</dd>' for pointer, value in proofs) + '</dl>')
    heading = escape(f"{finding['check_id']} · {finding['title']}")
    return (f'<details open data-check-id="{escape(finding["check_id"])}" data-status="{escape(status)}">'
            f'<summary>{heading} <strong>{escape(summary)}</strong></summary>{"".join(body)}</details>')


def _report_html(hostname, normalized, audit):
    huawei = audit['profile'].get('benchmark') in HUAWEI_IDS
    name = audit['profile']['name'] if huawei else 'CIS'
    title = f'Rapport d’audit {name} · {escape(hostname)}'
    profile = escape(audit['profile']['name'])
    configured = normalized.get('common') or normalized
    version = escape((audit['source']['release'] if huawei else configured.get('device', {}).get('software_version'))
                     or 'Version non renseignée')
    mode = 'Audit enrichi' if audit['profile'].get('audit_mode') == 'enriched' else 'Configuration seule'
    counts = ''.join(f'<li>{escape(status)} <strong>{count}</strong></li>' for status, count in audit['counts'].items())
    if audit['profile'].get('benchmark') == HUAWEI_V2:
        for key, label in [('compliance','Conformité parmi PASS et FAIL'),('coverage','Couverture sur le catalogue')]:
            metric = audit['metrics'][key]
            n, total = metric['numerator'],metric['denominator']
            rate = f'{100*n/total:.1f} %' if total else 'sans dénominateur'
            counts += f'<li>{label} <strong>{n}/{total} ({rate})</strong></li>'
        counts += f"<li>Erreurs techniques {len(audit['technical_errors'])}</li>"
        for item in audit['technical_errors']:
            counts += '<li>' + escape(json.dumps(item,ensure_ascii=False)) + '</li>'
    findings = ''.join(_finding_html(finding) for finding in audit['findings'])
    return f"""<!doctype html>
<html lang="fr"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'; base-uri 'none'">
<title>{title}</title><style>
body{{margin:24px auto;padding:0 16px;max-width:68rem;font:1rem/1.45 system-ui,sans-serif;color:#192a40;overflow-wrap:anywhere}}
header{{background:#142840;color:white;padding:20px;border-radius:8px}}
summary{{cursor:pointer;font-weight:600}} summary strong{{color:#415975;margin-left:.45rem}}
details{{border:1px solid #d4dee8;border-radius:6px;margin-block:8px;padding:10px}}
dd{{white-space:pre-wrap}} h3{{font-size:1rem}} @page{{size:A4;margin:13mm}}
@media print{{header{{background:white;color:#111;padding:0}}summary,h2,h3{{break-after:avoid}}}}
</style></head><body><main>
<header><h1>{title}</h1><p>{profile} · {version} · {mode}</p></header>
<section><h2>Synthèse des verdicts {name}</h2><ul>{counts}</ul></section>
<section><h2>Résultats détaillés</h2>{findings}</section></main></body></html>
"""


def _write_archive(output, normalized, audit, *, operational_evidence=None):
    configured = normalized.get('common') or normalized
    hostname = configured.get('system', {}).get('identity', {}).get('hostname') or 'equipement'
    projection = None
    nokia = audit.get('benchmark_id') == NOKIA_ID
    profile = audit.get('profile') or {}
    if nokia or profile.get('benchmark_id') == JUNIPER_ID or profile.get('benchmark') in HUAWEI_IDS:
        from reporting import exports
        if nokia:
            hostname = 'Nokia_SR_OS'
        documents = exports(audit, normalized, operational_evidence)
        html, projection = documents['html'], documents['report']
    else:
        html = _report_html(hostname, normalized, audit)
    slug = re.sub(r'[^A-Za-z0-9_.-]', '_', hostname.strip())[:120].rstrip('.') or 'equipement'
    name = f'Audit_{slug}.zip'
    output.parent.mkdir(parents=True, exist_ok=True)
    with TemporaryDirectory(dir=output.parent, prefix='.audit-') as staging:
        staged = Path(staging) / name
        with ZipFile(staged, 'w', compression=ZIP_DEFLATED) as archive:
            archive.writestr('report.html', html)
            if projection is not None:
                archive.writestr('report.json', json.dumps(projection, ensure_ascii=False, indent=2) + '\n')
            if operational_evidence is not None:
                archive.writestr('operational_evidence.json',json.dumps(operational_evidence,ensure_ascii=False,indent=2))
            for filename, value in (('normalized.json', normalized), ('audit.json', audit)):
                archive.writestr(filename, json.dumps(value, ensure_ascii=False, indent=2) + '\n')
        output.mkdir(exist_ok=False)
        return staged.replace(output / name)


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('input', type=Path)
    parser.add_argument('--output', type=Path, required=True)
    parser.add_argument('--benchmark', choices=(BENCHMARK_ID, LEGACY_ID, JUNIPER_ID, NOKIA_ID, *HUAWEI_IDS))
    parser.add_argument('--os-family', choices=('ios', 'iosxe', 'junos', 'huawei_vrp8', 'nokia_sros'), required=True)
    parser.add_argument('--huawei-model', help='Optional Huawei metadata')
    parser.add_argument('--huawei-release', help='Optional Huawei metadata')
    parser.add_argument('--huawei-policy', type=Path, help='Local Huawei V1.0 policy JSON')
    parser.add_argument('--configuration-source',choices=('unknown','committed','candidate'),default='unknown')
    parser.add_argument('--source-format',choices=('hierarchical','set','xml'))
    parser.add_argument('--context',type=Path,help='Local JSON business/network context')
    parser.add_argument('--observations',type=Path,help='Local JSON array of raw manual captures')
    parser.add_argument('--input-completeness', choices=('complete', 'partial', 'unknown'), default='unknown')
    parser.add_argument('--profile-level', choices=(1, 2), type=int, default=2)
    parser.add_argument('--only-level', action='store_true')
    args = parser.parse_args(argv)
    if args.benchmark is None:
        defaults = {'huawei_vrp8': HUAWEI_V2, 'nokia_sros': NOKIA_ID}
        if args.os_family not in defaults:
            parser.error('--benchmark is required for this platform')
        args.benchmark = defaults[args.os_family]
    nokia = args.os_family == 'nokia_sros'
    if nokia != (args.benchmark == NOKIA_ID):
        parser.error('Nokia requires --os-family nokia_sros and its DISA STIG benchmark')
    if nokia and (args.profile_level != 2 or args.only_level or args.observations or args.context
                  or args.configuration_source != 'unknown' or args.source_format
                  or args.input_completeness != 'unknown'):
        parser.error('Nokia uses native JSON configuration only')
    huawei = args.benchmark in HUAWEI_IDS
    if huawei != (args.os_family == 'huawei_vrp8'):
        parser.error('Huawei requires --os-family huawei_vrp8 and a matching benchmark')
    if huawei and (args.profile_level != 2 or args.only_level or args.observations or args.context
                   or args.configuration_source != 'unknown' or args.source_format):
        parser.error('Huawei uses configuration only')
    if huawei and args.huawei_policy and args.benchmark != HUAWEI_ID:
        parser.error('--huawei-policy applies only to the historical huawei-netengine-v1.0 benchmark')
    if not huawei and (args.huawei_model or args.huawei_release or args.huawei_policy):
        parser.error('Huawei options require the Huawei V1.0 benchmark')
    if args.benchmark == LEGACY_ID and (args.profile_level != 2 or args.only_level):
        parser.error('IOS 15 uses the cumulative Level 1 + Level 2 profile')
    source, output = args.input.resolve(), args.output.resolve()
    if output.exists() or output == source or output in source.parents:
        parser.error('Output must be a new directory separate from input')
    try:
        if nokia:
            from nokia.operation import analyze_file
            result = analyze_file(source, benchmark=args.benchmark)
            archive = _write_archive(output, result.normalized, result.audit)
            print(json.dumps(result.audit['summary'], sort_keys=True))
            print(archive)
            return 0
        if huawei:
            from huawei import analyze_configuration
            from huawei.audit_v1.policy import read_policy
            result = analyze_configuration(
                source.read_text(encoding='utf-8-sig'), platform=args.huawei_model,
                release=args.huawei_release, declared_complete=args.input_completeness == 'complete',
                policy=read_policy(args.huawei_policy) if args.huawei_policy else None,
                benchmark=args.benchmark,
            )
        elif args.os_family=='junos' or args.benchmark==JUNIPER_ID:
            from juniper.operation import analyze_request
            result=analyze_request(dict(configuration=source.read_text(encoding='utf-8-sig'),os_family=args.os_family,
                input_completeness=args.input_completeness,profile_level=args.profile_level,include_lower=not args.only_level,
                benchmark=args.benchmark,configuration_source=args.configuration_source,source_format=args.source_format,
                business_context=json.loads(args.context.read_text(encoding='utf-8-sig')) if args.context else None,
                show_outputs=json.loads(args.observations.read_text(encoding='utf-8-sig')) if args.observations else (),
                audit_mode='enriched' if args.observations else 'configuration_only'))
        else:
            result = analyze(source.read_text(encoding='utf-8-sig'), os_family=args.os_family,
                             input_completeness=args.input_completeness, profile_level=args.profile_level,
                             include_lower=not args.only_level, benchmark=args.benchmark)
        observations = result.operational_evidence.model_dump(mode='json') if args.os_family=='junos' and result.operational_evidence is not None else None
        archive = _write_archive(output, result.normalized, result.audit.model_dump(mode='json'),operational_evidence=observations)
    except NokiaInputError as exc:
        print('Configuration Nokia invalide / ' + str(exc))
        return 2
    except HuaweiInputError as exc:
        print('Configuration Huawei inexploitable / ' + str(exc))
        return 2
    except BenchmarkMismatch as exc:
        parser.error(str(exc))
    except Exception:
        print('Analysis or export failed. No raw exception or configuration is displayed.')
        return 2
    print(json.dumps(result.audit.counts, sort_keys=True))
    print(archive)
    return 0

if __name__ == '__main__':
    raise SystemExit(main())
