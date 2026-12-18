"""Normalize supported configurations and write normalized.json."""
import argparse
import json
from pathlib import Path
from parser.run_ttp import extract
from parser.platform import unsupported_platform
from normalizer.engine import normalize_captures
from normalizer.serialization import to_dict, to_json
from platforms import identify


def write_json(path, value):
    path.parent.mkdir(parents=True,exist_ok=True)
    path.write_text(json.dumps(value,indent=2,ensure_ascii=False)+'\n',encoding='utf-8')


def _normalize_model(text, *, os_family='ios', official=True):
    if unsupported_platform(text):raise ValueError('Unsupported non-IOS platform signature')
    extracted=extract(text,official=official,os_family=os_family)
    return normalize_captures(extracted,os_family=os_family)


def normalize(text, *, os_family='ios', official=True, platform=None, release=None,
              export_kind='unknown', declared_complete=False):
    """Return configured business facts. Parsing state is local to this call."""
    if os_family == 'nokia_sros':
        from nokia.operation import normalize as normalize_nokia
        return normalize_nokia(text)
    detected = identify(text)
    family = detected if os_family == 'auto' else os_family
    if family is None:
        raise ValueError('Unknown configuration platform; specify the family for ambiguous input')
    if detected == 'nokia_sros':
        if os_family == 'auto':
            from nokia.operation import normalize as normalize_nokia
            return normalize_nokia(text)
        raise ValueError('Native Nokia input requires the Nokia pipeline')
    if family == 'huawei_vrp8':
        from huawei import normalize_configuration
        return normalize_configuration(text, platform=platform, release=release,
                                       export_kind=export_kind, declared_complete=declared_complete,
                                       static_input=True).model_dump(mode='json')
    if family == 'junos':
        from juniper.normalize import normalize as normalize_junos
        return normalize_junos(text).model_dump(mode='json')
    if detected == 'junos':
        raise ValueError('Junos input requires the Juniper pipeline')
    return to_dict(_normalize_model(text, os_family=family, official=official))


def normalize_with_provenance(text, *, os_family='ios', official=True, limits=None, on_provenance_error='raise',
                              _evidence_sink=None, _terminal_inventory=False):
    """Opt-in Python result: unchanged normalized dict and a sealed SourceMap.

    No sidecar is written, no HTTP/CLI response format is changed. Credentials
    and unknown source lines are never copied into the provenance result.
    """
    from normalizer.engine import NormalizationEngine
    from normalizer.provenance import Collector, Limits, NormalizationResult, ProvenanceError, check_input
    try:
        limits = Limits() if limits is None else limits
        if not isinstance(limits, Limits):
            raise ProvenanceError('Invalid provenance limits')
        if on_provenance_error not in ('raise', 'unavailable'):
            raise ProvenanceError('Invalid provenance error policy')
        limits.check()
        unavailable = False
        try:
            check_input(text, limits)
        except Exception:
            if on_provenance_error == 'raise':
                raise
            unavailable = True
        if unsupported_platform(text):
            raise ProvenanceError('Unsupported non-IOS platform signature')
        categories = {} if _evidence_sink is not None else None
        extracted = extract(text, official=official, os_family=os_family, community_categories=categories)
        collector = None
        if not unavailable:
            try:
                collector = Collector(text, extracted, limits=limits)
            except Exception:
                if on_provenance_error == 'raise':
                    raise
                unavailable = True
        engine = NormalizationEngine(extracted, os_family=os_family, provenance=collector,
                                     provenance_errors=on_provenance_error,
                                     isolate_ingress=_terminal_inventory and _evidence_sink is not None)
        normalized = to_dict(engine.run())
        if _evidence_sink is not None:
            from normalizer.common.sensitive import community_facts
            _evidence_sink.update(community_facts(engine, categories, terminal_inventory=_terminal_inventory))
        if unavailable or engine.provenance_error or collector is None or collector.sidecar is None:
            if normalized['security'].get('withheld_ingress_acls'):
                raise ProvenanceError('Unsealed ACL coverage')
            return NormalizationResult(normalized=normalized, source_map=None,
                                       provenance_error='PROVENANCE_UNAVAILABLE')
        return NormalizationResult(normalized=normalized, source_map=collector.sidecar)
    except ProvenanceError:
        raise
    except Exception:
        raise ProvenanceError('Normalization with provenance failed') from None


def convert_file(source, output, *, os_family='ios', official=True, platform=None, release=None,
                 export_kind='unknown', declared_complete=False):
    """Normalize a file and return the written document."""
    source,output=Path(source),Path(output)
    if output.resolve()==source.resolve() or output.resolve() in source.resolve().parents or (output/'normalized.json').resolve()==source.resolve():
        raise ValueError('Output must not replace an input file or its parent')
    if os_family == 'nokia_sros':
        from nokia import normalize_file
        document = normalize_file(source)
        write_json(output/'normalized.json', document)
        return document
    if os_family in ('junos','huawei_vrp8','auto'):
        document=normalize(source.read_text(encoding='utf-8-sig'), os_family=os_family, official=official,
                           platform=platform, release=release, export_kind=export_kind,
                           declared_complete=declared_complete)
        output.mkdir(parents=True,exist_ok=True)
        write_json(output/'normalized.json',document)
        return document
    model=_normalize_model(source.read_text(encoding='utf-8-sig'),os_family=os_family,official=official)
    output.mkdir(parents=True,exist_ok=True)
    (output/'normalized.json').write_text(to_json(model),encoding='utf-8')
    return to_dict(model)


export_file=convert_file


def analyze_with_evidence(text, *, os_family='ios', official=True, profile_level=2, include_lower=True,
                          benchmark=None):
    """Configuration-only Python transaction, including safe pre-redaction facts.

    Supplementary SHOW artifacts are not accepted. Historical profile arguments
    are retained, while the application transaction is always cumulative.
    """
    from cis_operation import analyze
    return analyze(text, os_family=os_family, official=official,
                   profile_level=profile_level, include_lower=include_lower, benchmark=benchmark)


def main(argv=None):
    p=argparse.ArgumentParser(description='Cisco IOS/IOS-XE, Juniper Junos et Huawei VRP 8 → normalized.json')
    p.add_argument('input',type=Path);p.add_argument('--output',type=Path,required=True)
    p.add_argument('--os-family',choices=('ios','iosxe','junos','huawei_vrp8','nokia_sros','auto'),default='ios')
    p.add_argument('--platform', help='Modèle déclaré pour Huawei')
    p.add_argument('--release', help='Version déclarée pour Huawei')
    p.add_argument('--export-kind', choices=('unknown','include-default','current-configuration','all','inactive'), default='unknown')
    p.add_argument('--declared-complete', action='store_true', help='Indication de complétude fournie par le collecteur Huawei')
    args=p.parse_args(argv)
    if args.os_family == 'nokia_sros' and (args.platform or args.release
                                         or args.export_kind != 'unknown' or args.declared_complete):
        p.error('Nokia uses only the native JSON configuration')
    try:
        convert_file(args.input,args.output,os_family=args.os_family,platform=args.platform,release=args.release,
                     export_kind=args.export_kind,declared_complete=args.declared_complete)
    except (ValueError, OSError, RuntimeError):
        if args.os_family in ('huawei_vrp8','nokia_sros','auto'):
            p.exit(2, 'Normalisation impossible. Vérifier la famille, le fichier et les dépendances.\n')
        raise
    print(args.output/'normalized.json')
    return 0


if __name__=='__main__':raise SystemExit(main())
