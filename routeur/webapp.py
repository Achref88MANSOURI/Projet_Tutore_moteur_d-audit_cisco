#!/usr/bin/env python3
"""Local HTTP adapter for the network-config-normalizer-ttp with CIS audit dashboard.

- Serves web/index.html from the SAME origin as /api/*
- Reuses the repo's real cli.py and audit modules
- Passes input/output through pipes, without writing uploaded configurations
- Binds to 127.0.0.1; do not expose to the network
"""
from __future__ import annotations

import json
import os
import socket
import subprocess
import sys
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, urlsplit

from parser.platform import unsupported_platform
from audit.models import AuditReport, export_audit_report
from audit.catalog.xe17_loader import (
    BENCHMARK_ID, LEGACY_ID, BenchmarkMismatch, CISIOSXE17Catalog, XE17_PROFILE_NAME, require_version_family,
)
from audit.diagnostics import evaluate_configuration_diagnostics
from schemas.router_contract_v1 import RouterContractV1
from web_analysis_limits import MAX_CONFIG_BYTES, MAX_REQUEST_BYTES, TIMEOUT_SECONDS
from juniper import BENCHMARK_ID as JUNIPER_ID
from nokia.catalogue import BENCHMARK_ID as NOKIA_ID
from huawei.audit_v2.catalogue import ID as HUAWEI_ID, catalogue as huawei_catalogue
from cis_operation import (
    CUMULATIVE_INCLUDE_LOWER, CUMULATIVE_PROFILE_LEVEL,
    CUMULATIVE_PROFILE_NAME,
)

ROOT = Path(__file__).resolve().parent
INDEX = ROOT / "web" / "index.html"
CLI = ROOT / "cli.py"
MAX_ANALYSIS_RESPONSE_BYTES = MAX_REQUEST_BYTES


def _analysis_payload(response) -> dict:
    """Build the dashboard DTO with a separate user-facing JSON export."""
    payload = response.model_dump(mode='json')
    # Keep the detailed report for dashboard proofs and existing CSV/HTML
    # exports, while exposing the deliberately reduced JSON download payload.
    payload['audit_export'] = export_audit_report(response.audit)
    payload['audit_export']['diagnostics'] = payload.get('diagnostics', [])
    if payload.get('contextual_policy') is not None:
        payload['audit_export']['contextual_policy'] = payload['contextual_policy']
    if response.coverage_diagnostics is not None:
        payload['audit_export']['coverage_diagnostics'] = payload['coverage_diagnostics']
    if response.configured_audit is not None:
        payload['audit_export']['configured_audit'] = export_audit_report(response.configured_audit)
        payload['audit_export']['operational_evidence'] = payload['operational_evidence']
        payload['audit_export']['operational_findings'] = [
            {key: value for key, value in finding.model_dump(mode='json').items()
             if key in ('check_id', 'reason', 'technical_observation', 'operational_sources')}
            for finding in response.audit.findings if finding.operational_sources
        ]
    return payload


def _validate_legacy_profile_parameters(profile_level: int, include_lower: bool) -> None:
    """Validate retained API parameters before applying the cumulative profile.

    Valid historical selections are accepted for wire compatibility, but the
    application boundary always replaces them with the cumulative profile.
    """
    if type(profile_level) is not int or profile_level not in (1, 2):
        raise ValueError("profile_level doit être 1 ou 2.")
    if type(include_lower) is not bool:
        raise ValueError("include_lower doit être un booléen.")


def analyze(configuration: str, *, os_family='ios', profile_level=2, include_lower=True,
            input_completeness='unknown', audit_mode='configuration_only', show_outputs=(), security_context=None,
            benchmark=None, configuration_source='unknown', include_coverage_diagnostics=False,
            business_context=None, source_format=None, platform=None, security_policy=None) -> dict:
    """One isolated producer verifies seals before emitting public evidence.

    The pipe carries a trusted worker's public response, never an imported
    SourceMap. subprocess.run kills and reaps this worker on timeout.
    """
    from web_analysis import (AnalysisInputError, AnalysisResponse, AnalysisOutputTooLarge, validate_public_response,
                              OUTPUT_LIMIT_EXIT, BENCHMARK_MISMATCH_EXIT, SOURCE_INPUT_EXIT, CONTEXT_INPUT_EXIT)
    if security_policy is not None and (os_family != 'ios' or benchmark not in (None, LEGACY_ID)):
        raise AnalysisInputError('Politique réservée à IOS 15.')
    if os_family == 'nokia_sros' or benchmark == NOKIA_ID:
        from nokia.web import produce
        if (os_family != 'nokia_sros' or benchmark not in (None, NOKIA_ID)
                or audit_mode != 'configuration_only' or show_outputs or security_context is not None
                or business_context is not None or source_format is not None or platform is not None
                or profile_level != 2 or not include_lower or input_completeness != 'unknown'
                or configuration_source != 'unknown' or include_coverage_diagnostics):
            raise AnalysisInputError('Nokia requiert son profil DISA STIG en configuration seule.')
        return produce(configuration)
    if os_family == 'huawei_vrp8':
        from huawei.audit_v2.web import produce
        if benchmark not in (None,HUAWEI_ID) or audit_mode != 'configuration_only' or show_outputs:
            raise AnalysisInputError('Profil Huawei invalide')
        return produce(configuration)
    junos=os_family=='junos' or benchmark==JUNIPER_ID
    if not junos:_validate_legacy_profile_parameters(profile_level, include_lower)
    payload=dict(configuration=configuration, os_family=os_family,
        profile_level=profile_level if junos else CUMULATIVE_PROFILE_LEVEL,
        include_lower=include_lower if junos else CUMULATIVE_INCLUDE_LOWER,
        input_completeness=input_completeness,audit_mode=audit_mode,show_outputs=show_outputs,
        security_context=security_context,benchmark=benchmark,configuration_source=configuration_source,
        include_coverage_diagnostics=include_coverage_diagnostics)
    policy_args = {}
    if security_policy is not None:
        from web_analysis import validate_request
        payload['security_policy'] = security_policy
        policy_args['policy_request'] = validate_request(payload)
    if junos:payload.update(business_context=business_context,source_format=source_format,platform=platform)
    process = subprocess.run(
        [sys.executable, '-m', 'web_analysis'],
        input=json.dumps(payload,ensure_ascii=False).encode('utf-8'),
        cwd=ROOT, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, timeout=TIMEOUT_SECONDS,
    )
    if process.returncode == OUTPUT_LIMIT_EXIT or len(process.stdout) > MAX_ANALYSIS_RESPONSE_BYTES:
        raise AnalysisOutputTooLarge('Analysis response limit exceeded')
    if process.returncode == BENCHMARK_MISMATCH_EXIT:
        raise BenchmarkMismatch('La version de la configuration ne correspond pas au référentiel sélectionné.')
    if process.returncode == CONTEXT_INPUT_EXIT:
        raise AnalysisInputError('Contexte IOS invalide ou périmé. Recommencez depuis la configuration courante.')
    if process.returncode == SOURCE_INPUT_EXIT:
        raise AnalysisInputError('Importez la sortie texte non filtrée de show running-config all.')
    if process.returncode == 6:
        raise AnalysisInputError('Configuration Junos invalide, tronquée ou syntaxe non prise en charge.')
    if process.returncode != 0:
        raise RuntimeError('Analysis worker failed')
    response = AnalysisResponse.model_validate_json(process.stdout)
    validate_public_response(response, audit_mode=audit_mode, benchmark=benchmark or (JUNIPER_ID if junos else LEGACY_ID), **policy_args)
    result = _analysis_payload(response)
    if junos:
        from reporting import exports
        result.update(exports(result['audit'], result['normalized'], result.get('operational_evidence')))
    return result


def normalize(configuration: str, *, os_family: str = 'ios') -> dict:
    """Call cli.normalize in an isolated process, with the existing timeout."""
    from platforms import identify
    if os_family == 'nokia_sros' or (os_family == 'auto' and identify(configuration) == 'nokia_sros'):
        from nokia.web import produce
        return produce(configuration, analysis=False)
    worker = (
        'import json,sys; from cli import normalize; '
        'request=json.load(sys.stdin); '
        'json.dump(normalize(request["configuration"], os_family=request["os_family"]), sys.stdout)'
    )
    process = subprocess.run(
        [sys.executable, '-c', worker],
        input=json.dumps(dict(configuration=configuration, os_family=os_family)),
        cwd=ROOT, capture_output=True, text=True, encoding='utf-8',
        errors='replace', timeout=TIMEOUT_SECONDS,
    )
    if process.returncode != 0:
        raise RuntimeError('CLI normalization failed')
    document = json.loads(process.stdout)
    if os_family in ('junos','auto') and document.get('os_family')=='junos':
        from juniper.models import JunosConfiguration
        return JunosConfiguration.model_validate(document).model_dump(mode='json')
    return RouterContractV1.model_validate(document).model_dump(mode='json')


def audit_cis(normalized_document: dict, *, profile_level: int = 2, include_lower: bool = True,
              evidence: dict | None = None, input_completeness: str = 'unknown',
              platform_family: str = 'unknown', benchmark=None) -> dict:
    """Run CIS audit on a normalized document via isolated process."""
    _validate_legacy_profile_parameters(profile_level, include_lower)
    worker = (
        'import json,sys; from audit.cis import audit_cis_normalized; '
        'request=json.load(sys.stdin); '
        'report=audit_cis_normalized(request["document"], profile_level=request["profile_level"], '
        'include_lower=request["include_lower"], evidence=request.get("evidence"), '
        'input_completeness=request["input_completeness"], platform_family=request["platform_family"], '
        'benchmark=request["benchmark"]); '
        'json.dump(report.model_dump(mode="json"), sys.stdout)'
    )
    process = subprocess.run(
        [sys.executable, '-c', worker],
        input=json.dumps(dict(
            document=normalized_document,
            profile_level=CUMULATIVE_PROFILE_LEVEL,
            include_lower=CUMULATIVE_INCLUDE_LOWER,
            evidence=evidence,
            input_completeness=input_completeness,
            platform_family=platform_family, benchmark=benchmark,
        )),
        cwd=ROOT, capture_output=True, text=True, encoding='utf-8',
        errors='replace', timeout=TIMEOUT_SECONDS,
    )
    if process.returncode != 0:
        raise RuntimeError('CIS audit failed')
    return json.loads(process.stdout)


def _operational_input(registry):
    from schemas.operational_evidence_v1 import COMMAND_ARGUMENT_PATTERNS, MAX_CAPTURES, MAX_CAPTURE_BYTES, MAX_TOTAL_BYTES

    supported = [name for name, adapter in registry.items() if adapter is not None]
    return {
        'supported_commands': supported,
        'max_captures': MAX_CAPTURES, 'max_capture_bytes': MAX_CAPTURE_BYTES, 'max_total_bytes': MAX_TOTAL_BYTES,
        'command_arguments': {
            name: {'pattern': pattern, 'required': name == 'show ip interface'}
            for name, pattern in COMMAND_ARGUMENT_PATTERNS.items() if name in supported
        },
    }


def _xe17_catalog_metadata():
    from schemas.operational_evidence_v1 import RELEVANT_FIELDS
    from show_parsers.registry import XE17_REGISTRY
    from show_parsers.xe17_needs import DECISION_FIELDS, MANUAL_FIELDS
    from audit.cis_xe17 import verify_registry

    catalogue = CISIOSXE17Catalog()
    verify_registry(catalogue)
    controls = catalogue.controls
    automated = sorted(c['id'] for c in controls if c['assessment'] == 'Automated')
    manual = sorted(c['id'] for c in controls if c['assessment'] == 'Manual')
    families = {}
    for control in controls:
        counts = families.setdefault(control['family'], {'count': 0, 'level1': 0, 'level2': 0})
        counts['count'] += 1
        counts['level1'] += int(control['profile_level'] == 'Level 1')
        counts['level2'] += 1
    return {
        'audit_profile': {
            'name': XE17_PROFILE_NAME, 'benchmark_id': BENCHMARK_ID, 'benchmark_version': '2.2.2',
            'profile_level': 2, 'include_lower': True,
            'catalog_controls': len(controls), 'eligible_controls': len(controls),
            'audit_mode': 'configuration_only',
            'audit_modes': ['configuration_only', 'enriched'],
        },
        'operational_input': {
            **_operational_input(XE17_REGISTRY),
            'commands': {
                name: {
                    'observed_fields': RELEVANT_FIELDS[name],
                    'usable_fields': DECISION_FIELDS.get(name, MANUAL_FIELDS.get(name, ())),
                    'purpose': ('prerequisite' if name == 'show version' else
                                'verdict' if name in DECISION_FIELDS else 'manual_review'),
                }
                for name, adapter in XE17_REGISTRY.items() if adapter is not None
            },
        },
        'total_controls': len(controls), 'families': families, 'controls': controls,
        'catalog_metadata': catalogue.metadata,
        'registered_evaluator_ids': automated, 'evaluator_count': len(automated),
        'automatic_evaluator_ids': automated, 'automatic_evaluator_count': len(automated),
        'manual_control_ids': manual, 'manual_control_count': len(manual),
        'automatic_without_evaluator_ids': [], 'automatic_without_evaluator_count': 0,
        'excluded_controls': [],
    }


def _query_benchmark(path):
    values = parse_qs(urlsplit(path).query, keep_blank_values=True).get('benchmark', [LEGACY_ID])
    if len(values) != 1 or values[0] not in (LEGACY_ID, BENCHMARK_ID, JUNIPER_ID, HUAWEI_ID, NOKIA_ID):
        raise ValueError('Référentiel invalide.')
    return values[0]


def get_catalog_metadata(benchmark=LEGACY_ID) -> dict:
    if benchmark == NOKIA_ID:
        from nokia.catalogue import catalogue
        return catalogue()
    if benchmark == HUAWEI_ID:
        return {'benchmark_id':HUAWEI_ID,'name':'Huawei NetEngine 8000 V2.0','controls':len(huawei_catalogue())}
    """Get CIS catalog metadata for dashboard."""
    if benchmark==JUNIPER_ID:
        from juniper.catalog import metadata,controls
        from juniper.rules import AUTOMATED_RULES
        from juniper.operational import COMMANDS
        rows=controls();manual=[c['id'] for c in rows if c['cis_assessment_type']=='Manual']
        missing=[c['id'] for c in rows if c['cis_assessment_type']=='Automated' and c['id'] not in AUTOMATED_RULES]
        return {'audit_profile':{**metadata(),'name':'CIS Juniper OS v2.1.0','profile_level':2,'include_lower':True,'catalog_controls':178,'eligible_controls':178},
            'total_controls':178,'families':{d:{'count':sum(c['id'].startswith(d+'.') for c in rows),'level1':sum(c['id'].startswith(d+'.') and c['profile']=='Level 1' for c in rows),'level2':sum(c['id'].startswith(d+'.') for c in rows)} for d in '123456'},
            'catalog_metadata':metadata(),'controls':[{**c,'family':c['id'].split('.')[0],'profile_level':c['profile'],'assessment':c['cis_assessment_type']} for c in rows],'registered_evaluator_ids':list(AUTOMATED_RULES),'evaluator_count':len(AUTOMATED_RULES),
            'automatic_evaluator_ids':list(AUTOMATED_RULES),'automatic_evaluator_count':len(AUTOMATED_RULES),'manual_control_ids':manual,'manual_control_count':len(manual),
            'automatic_without_evaluator_ids':missing,'automatic_without_evaluator_count':len(missing),'excluded_controls':[],
            'operational_input':{'supported_commands':['show version']+[c+' | display xml' for c in COMMANDS], 'command_arguments':{},
                'max_captures':16,'max_capture_bytes':256*1024,'max_total_bytes':1024*1024}}
    if benchmark == BENCHMARK_ID:
        return _xe17_catalog_metadata()
    if benchmark != LEGACY_ID:
        raise ValueError('Unsupported CIS benchmark')
    from audit.catalog.loader import CISIOS15Catalog
    from audit.cis import _build_evaluator_registry
    from audit.catalog.execution_scope import automatic_controls, exclusions
    from show_parsers.registry import REGISTRY

    catalog = CISIOS15Catalog()
    controls = catalog.controls_for_profile(2)
    families: dict[str, dict[str, int]] = {}
    for control in controls:
        family = control["family"]
        counts = families.setdefault(family, {"count": 0, "level1": 0, "level2": 0})
        counts["count"] += 1
        level = int(control["profile_level"].split()[-1])
        counts["level1"] += int(level == 1)
        counts["level2"] += int(level <= 2)

    # These details are source-derived metadata. Evaluator availability comes
    # from the live registry; manifest flags such as `tested` are not evidence.
    registry = _build_evaluator_registry()
    evaluator_ids = sorted(registry.all_registered())
    automatic_ids = sorted(c['id'] for c in automatic_controls(controls) if registry.get(c['id']) is not None)
    excluded = {c['control_id']: c for c in exclusions(controls)}
    eligible = [c for c in controls if c['id'] not in excluded]
    manual_ids = sorted(c['id'] for c in eligible if c.get('assessment') == 'Manual')
    automatic_without_evaluator_ids = sorted(
        c['id'] for c in eligible
        if c.get('assessment') != 'Manual' and registry.get(c['id']) is None)
    manifest_rules = get_manifest().get("rules", [])
    catalog_ids = {item["id"] for item in controls}
    manifest_ids = {item.get("control_id") for item in manifest_rules}
    consistency = {
        "catalog_count": len(catalog_ids),
        "manifest_count": len(manifest_ids),
        "catalog_missing_from_manifest": sorted(catalog_ids - manifest_ids),
        "manifest_missing_from_catalog": sorted(manifest_ids - catalog_ids),
        "evaluator_ids_missing_from_catalog": sorted(set(evaluator_ids) - catalog_ids),
    }
    return {
        "audit_profile": {
            "name": CUMULATIVE_PROFILE_NAME,
            "benchmark_id": LEGACY_ID,
            "benchmark_version": "4.1.1",
            "profile_level": CUMULATIVE_PROFILE_LEVEL,
            "include_lower": CUMULATIVE_INCLUDE_LOWER,
            "catalog_controls": len(controls),
            "eligible_controls": len(eligible),
            "audit_mode": "configuration_only",
            "enriched_eligible_controls": len(automatic_controls(controls, enriched=True)),
            "enriched_level_1_controls": sum(c['profile_level'] == 'Level 1'
                                              for c in automatic_controls(controls, enriched=True)),
            "enriched_level_2_controls": sum(c['profile_level'] == 'Level 2'
                                              for c in automatic_controls(controls, enriched=True)),
            "enriched_automatic_controls": sum(c.get('assessment') != 'Manual'
                                               for c in automatic_controls(controls, enriched=True)),
        },
        "total_controls": len(controls),
        "operational_input": _operational_input(REGISTRY),
        "families": families,
        "catalog_metadata": catalog.metadata,
        "controls": [{**{key: item.get(key) for key in (
            "id", "title", "family", "profile_level", "assessment", "description",
            "rationale", "audit", "remediation", "remediation_command_templates",
        )}, "execution_status": excluded[item['id']]['status'] if item['id'] in excluded else 'ELIGIBLE_FOR_CONFIGURATION_AUDIT'} for item in controls],
        "registered_evaluator_ids": evaluator_ids,
        "evaluator_count": len(evaluator_ids),
        "automatic_evaluator_ids": automatic_ids,
        "automatic_evaluator_count": len(automatic_ids),
        "manual_control_ids": manual_ids,
        "manual_control_count": len(manual_ids),
        "automatic_without_evaluator_ids": automatic_without_evaluator_ids,
        "automatic_without_evaluator_count": len(automatic_without_evaluator_ids),
        "excluded_controls": list(excluded.values()),
        "consistency": consistency,
    }


def get_manifest(benchmark=LEGACY_ID) -> dict:
    if benchmark == NOKIA_ID:
        from nokia.catalogue import manifest
        return manifest()
    if benchmark == HUAWEI_ID:
        return {'metadata':get_catalog_metadata(benchmark),'rules':list(huawei_catalogue().values())}
    """Get the CIS rule manifest."""
    if benchmark==JUNIPER_ID:
        from juniper.catalog import metadata,controls
        return {'metadata':metadata(),'rules':[{**c,'control_id':c['id'],'check_id':'CIS-'+c['id'],'family':c['id'].split('.')[0],'profile_level':c['profile'],'benchmark_assessment':c['cis_assessment_type']} for c in controls()]}
    if benchmark == BENCHMARK_ID:
        catalogue = CISIOSXE17Catalog()
        return {'metadata': catalogue.metadata, 'rules': [
            {**control, 'control_id': control['id'], 'benchmark_assessment': control['assessment']}
            for control in catalogue.controls]}
    if benchmark != LEGACY_ID:
        raise ValueError('Unsupported CIS benchmark')
    manifest_path = ROOT / "audit" / "catalog" / "cis_ios15_rule_manifest.json"
    return json.loads(manifest_path.read_text(encoding="utf-8"))


class LocalServer(ThreadingHTTPServer):
    # Windows permits two listeners on the same address with SO_REUSEADDR.
    # An older HTTP process can then validate a new worker's output against
    # the schema it imported at startup.
    allow_reuse_address = os.name != 'nt'
    allow_reuse_port = False

    def server_bind(self):
        if os.name == 'nt':
            self.socket.setsockopt(socket.SOL_SOCKET, socket.SO_EXCLUSIVEADDRUSE, 1)
        super().server_bind()

    def __init__(self, *args, **kwargs):
        # Complete the shared validation/audit import graph before HTTP threads
        # can race the first /api/catalog and /api/analyze requests. This does
        # not run an audit or transfer any SourceMap across process boundaries.
        import web_analysis
        self.normalization_lock = threading.Lock()
        self.audit_lock = threading.Lock()
        super().__init__(*args, **kwargs)


class Handler(BaseHTTPRequestHandler):
    def local_request(self) -> bool:
        hosts = {f'127.0.0.1:{self.server.server_port}', f'localhost:{self.server.server_port}'}
        if self.server.server_port == 80:
            hosts.update(('127.0.0.1', 'localhost'))
        host = self.headers.get('Host', '').lower()
        origin = self.headers.get('Origin')
        return host in hosts and (origin is None or origin == 'http://' + host)

    def send_json(self, status: int, data: dict, *, escape_html: bool = False) -> None:
        serialized = json.dumps(data, ensure_ascii=False)
        if escape_html:
            # Data remains identical after JSON decoding; it is never HTML.
            for value, escaped in (('&', '\\u0026'), ('<', '\\u003c'), ('>', '\\u003e'),
                                   ('\u2028', '\\u2028'), ('\u2029', '\\u2029')):
                serialized = serialized.replace(value, escaped)
        encoded = serialized.encode("utf-8")
        if escape_html and len(encoded) > MAX_ANALYSIS_RESPONSE_BYTES:
            from web_analysis import AnalysisOutputTooLarge
            raise AnalysisOutputTooLarge('Analysis response limit exceeded')
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(encoded)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.end_headers()
        self.wfile.write(encoded)

    def do_GET(self) -> None:
        path = self.path.split("?", 1)[0]
        if path == "/api/health":
            self.send_json(200, {"status": "ok", "engine": "cli.normalize", "contract": RouterContractV1.__name__,
                                 "audit_profile": CUMULATIVE_PROFILE_NAME, "ready": CLI.is_file()})
        elif path in ("/api/catalog", "/api/manifest"):
            try:
                benchmark = _query_benchmark(self.path)
            except ValueError as exc:
                self.send_json(400, {'error': str(exc)})
                return
            try:
                loader = get_catalog_metadata if path == "/api/catalog" else get_manifest
                self.send_json(200, loader(benchmark))
            except Exception:
                self.send_json(500, {"error": "Failed to load benchmark metadata"})
        elif path in ("/", "/index.html"):
            if not INDEX.is_file():
                self.send_json(500, {"error": "web/index.html introuvable."})
                return
            content = INDEX.read_bytes()
            self.send_response(200)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Content-Length", str(len(content)))
            self.send_header("Cache-Control", "no-store")
            self.send_header("X-Content-Type-Options", "nosniff")
            self.end_headers()
            self.wfile.write(content)
        elif path == "/favicon.ico":
            self.send_response(204)
            self.end_headers()
        else:
            self.send_json(404, {"error": "Ressource introuvable."})

    def do_POST(self) -> None:
        path = self.path.split("?", 1)[0]
        if path == "/api/normalize":
            self.handle_normalize()
        elif path == "/api/audit":
            self.handle_audit()
        elif path == "/api/analyze":
            self.handle_analyze()
        else:
            self.send_json(404, {"error": "Route API inconnue."})

    def handle_analyze(self) -> None:
        from web_analysis import (AnalysisInputError, AnalysisInputTooLarge, AnalysisOutputTooLarge,
                                  decode_request, validate_request)
        if not self.local_request():
            self.send_json(403, {'error': 'Utilisez le serveur local.'})
            return
        if '?' in self.path:
            self.send_json(400, {'error': 'Paramètres d’analyse invalides.'})
            return
        if self.headers.get('Transfer-Encoding') is not None or len(self.headers.get_all('Content-Length', [])) != 1:
            self.send_json(400, {'error': 'En-têtes d’analyse invalides.'})
            return
        try:
            length = int(self.headers.get('Content-Length', '0'))
        except (ValueError, TypeError):
            self.send_json(400, {'error': 'Content-Length invalide.'})
            return
        if not 0 < length <= MAX_REQUEST_BYTES:
            self.send_json(413, {'error': 'Requête trop volumineuse ou vide.'})
            return
        if self.headers.get('Content-Type', '').split(';', 1)[0].strip().lower() != 'application/json':
            self.send_json(415, {'error': 'Content-Type doit être application/json.'})
            return
        try:
            self.connection.settimeout(TIMEOUT_SECONDS)
            payload = decode_request(self.rfile.read(length).decode('utf-8'))
            if isinstance(payload, dict) and (payload.get('os_family') == 'nokia_sros' or payload.get('benchmark') == NOKIA_ID):
                from nokia.web import Request
                try:
                    request = Request.model_validate(payload)
                except ValueError:
                    self.send_json(400, {'error': 'Nokia requiert son profil DISA STIG, le mode configuration_only et le JSON natif seul.'})
                    return
            elif isinstance(payload,dict) and payload.get('os_family') == 'huawei_vrp8':
                from huawei.audit_v2.web import Request
                try:
                    request = Request.model_validate(payload)
                except ValueError:
                    raise AnalysisInputError('Requête Huawei invalide') from None
            else:
                request = validate_request(payload)
        except TimeoutError:
            self.send_json(408, {'error': 'Lecture de la requête expirée.'})
            return
        except AnalysisInputTooLarge:
            self.send_json(413, {'error': 'Les données dépassent la limite autorisée.'})
            return
        except BenchmarkMismatch as exc:
            self.send_json(422, {'error': str(exc)})
            return
        except (UnicodeError, AnalysisInputError):
            self.send_json(400, {'error': 'Paramètres d’analyse invalides.'})
            return
        if request.os_family not in ('junos','huawei_vrp8','nokia_sros') and unsupported_platform(request.configuration):
            self.send_json(422, {'error': 'Plateforme Cisco IOS/IOS-XE requise.'})
            return
        if not CLI.is_file():
            self.send_json(500, {'error': 'Moteur indisponible.'})
            return
        # Share the historical resource budget, without queuing another parse.
        locks = (self.server.normalization_lock, self.server.audit_lock)
        acquired = []
        for lock in locks:
            if not lock.acquire(blocking=False):
                for held in reversed(acquired):
                    held.release()
                self.send_json(429, {'error': 'Une analyse est déjà en cours.'})
                return
            acquired.append(lock)
        started = time.perf_counter()
        try:
            response = analyze(**request.model_dump(mode='json'))
            response['duration_ms'] = round((time.perf_counter() - started) * 1000)
            self.send_json(200, response, escape_html=True)
        except subprocess.TimeoutExpired:
            self.send_json(504, {'error': 'L’analyse a dépassé le délai autorisé.'})
        except BenchmarkMismatch as exc:
            self.send_json(422, {'error': str(exc)})
        except AnalysisInputTooLarge:
            self.send_json(413, {'error': 'Les données dépassent la limite autorisée.'})
        except AnalysisInputError as exc:
            if request.os_family == 'nokia_sros':
                self.send_json(400, {'error': str(exc), 'code': 'INVALID_NOKIA_INPUT'})
            elif request.os_family == 'huawei_vrp8':
                self.send_json(400, {'error':str(exc),'code':'INVALID_HUAWEI_INPUT'})
            else:
                self.send_json(400, {'error': str(exc), 'code': 'INVALID_RUN_ALL_SOURCE'})
        except AnalysisOutputTooLarge:
            self.send_json(413, {'error': 'Résultat d’analyse trop volumineux.'})
        except Exception:
            self.send_json(500, {'error': 'L’analyse a échoué.'})
        finally:
            for held in reversed(acquired):
                held.release()

    def handle_normalize(self) -> None:
        from web_analysis import AnalysisInputError, AnalysisOutputTooLarge, decode_request
        if not self.local_request():
            self.send_json(403, {"error": "Utilisez l'interface depuis le serveur local."})
            return
        try:
            length = int(self.headers.get("Content-Length", "0"))
        except (TypeError, ValueError):
            self.send_json(400, {"error": "En-tête Content-Length invalide."})
            return
        if not 0 < length <= MAX_REQUEST_BYTES:
            self.send_json(413, {"error": "Requête trop volumineuse ou vide."})
            return
        if self.headers.get("Content-Type", "").split(";", 1)[0].strip().lower() != "application/json":
            self.send_json(415, {"error": "Content-Type doit être application/json."})
            return
        try:
            payload = decode_request(self.rfile.read(length).decode("utf-8"))
            if not isinstance(payload, dict):
                raise ValueError("Le corps doit être un objet JSON.")
            configuration = payload.get("configuration")
            os_family = payload.get("os_family", "ios")
            if not isinstance(configuration, str) or not configuration.strip():
                raise ValueError("La configuration doit être du texte non vide.")
            configuration = configuration.removeprefix('\ufeff')
            if '\x00' in configuration:
                raise ValueError("La configuration doit être du texte UTF-8 sans octet nul.")
            if len(configuration.encode("utf-8")) > MAX_CONFIG_BYTES:
                self.send_json(413, {"error": "La configuration dépasse 2 Mio."})
                return
            if os_family not in ("ios", "iosxe", "junos", "nokia_sros", "auto"):
                raise ValueError("Famille de configuration non prise en charge.")
            if os_family == 'nokia_sros' or payload.get('benchmark') == NOKIA_ID:
                from nokia.web import Request
                try:
                    Request.model_validate(payload)
                except ValueError:
                    raise ValueError('Paramètres de normalisation Nokia invalides.') from None
        except UnicodeError:
            self.send_json(400, {"error": "La configuration doit être du texte UTF-8 valide."})
            return
        except (json.JSONDecodeError, ValueError) as exc:
            self.send_json(400, {"error": str(exc)})
            return

        if os_family != 'nokia_sros' and unsupported_platform(configuration):
            self.send_json(422, {"error": "Cette plateforme n'est pas prise en charge. Utilisez une configuration Cisco IOS ou IOS-XE."})
            return

        if not CLI.is_file():
            self.send_json(500, {"error": "cli.py introuvable. Placez webapp.py à la racine du dépôt."})
            return

        started = time.perf_counter()
        lock = self.server.normalization_lock
        if not lock.acquire(blocking=False):
            self.send_json(429, {"error": "Une normalisation est déjà en cours. Réessayez dans quelques instants."})
            return
        try:
            normalized = normalize(configuration, os_family=os_family)
            duration = round((time.perf_counter() - started) * 1000)
            is_nokia = normalized.get('source', {}).get('format') == 'nokia-sros-native-json'
            self.send_json(200, {"normalized": normalized, "duration_ms": duration}, escape_html=is_nokia)
            print(f"[OK] {os_family}, {len(configuration)} caractères, {duration} ms")
        except subprocess.TimeoutExpired:
            self.send_json(504, {"error": "Le moteur a dépassé 120 secondes."})
        except AnalysisOutputTooLarge:
            self.send_json(413, {"error": "Résultat de normalisation trop volumineux."})
        except AnalysisInputError as exc:
            self.send_json(400, {"error": str(exc)})
        except Exception:
            self.send_json(500, {"error": "La normalisation a échoué. Vérifiez la configuration et réessayez."})
        finally:
            lock.release()

    def handle_audit(self) -> None:
        if not self.local_request():
            self.send_json(403, {"error": "Utilisez l'interface depuis le serveur local."})
            return
        try:
            length = int(self.headers.get("Content-Length", "0"))
        except (TypeError, ValueError):
            self.send_json(400, {"error": "En-tête Content-Length invalide."})
            return
        if not 0 < length <= MAX_REQUEST_BYTES:
            self.send_json(413, {"error": "Requête trop volumineuse ou vide."})
            return
        if self.headers.get("Content-Type", "").split(";", 1)[0].strip().lower() != "application/json":
            self.send_json(415, {"error": "Content-Type doit être application/json."})
            return
        try:
            payload = json.loads(self.rfile.read(length).decode("utf-8"))
            if not isinstance(payload, dict):
                raise ValueError("Le corps doit être un objet JSON.")
            normalized = payload.get("normalized")
            profile_level = payload.get("profile_level", CUMULATIVE_PROFILE_LEVEL)
            include_lower = payload.get("include_lower", True)
            evidence = payload.get("evidence")
            benchmark = payload.get("benchmark")
            input_completeness = payload.get("input_completeness", "unknown")
            platform_family = payload.get("platform_family", "unknown")
            if not isinstance(normalized, dict):
                raise ValueError("Le document normalisé est requis.")
            if type(profile_level) is not int or profile_level not in (1, 2):
                raise ValueError("profile_level doit être 1 ou 2.")
            if not isinstance(include_lower, bool):
                raise ValueError("include_lower doit être un booléen.")
            if evidence is not None and not isinstance(evidence, dict):
                raise ValueError("evidence doit être un objet JSON.")
            if input_completeness not in ("complete", "partial", "unknown"):
                raise ValueError("input_completeness doit être complete, partial ou unknown.")
            if platform_family not in ("ios", "iosxe", "unknown"):
                raise ValueError("platform_family doit être ios, iosxe ou unknown.")
            try:
                normalized = RouterContractV1.model_validate(normalized).model_dump(mode="json")
            except Exception:
                raise ValueError("Le document normalisé ne respecte pas RouterContractV1.") from None
            from cis_operation import check_benchmark_request
            check_benchmark_request(benchmark, platform_family, 'configuration_only')
            if benchmark is not None:
                require_version_family(normalized['device'].get('software_version'),
                                       17 if benchmark == BENCHMARK_ID else 15)
        except BenchmarkMismatch as exc:
            self.send_json(422, {'error': str(exc)})
            return
        except (json.JSONDecodeError, ValueError) as exc:
            self.send_json(400, {"error": str(exc)})
            return

        lock = self.server.audit_lock
        if not lock.acquire(blocking=False):
            self.send_json(429, {"error": "Un audit est déjà en cours. Réessayez dans quelques instants."})
            return
        try:
            report = audit_cis(normalized, profile_level=CUMULATIVE_PROFILE_LEVEL,
                               include_lower=CUMULATIVE_INCLUDE_LOWER,
                               evidence=evidence, input_completeness=input_completeness,
                               platform_family=platform_family, benchmark=benchmark)
            exported = export_audit_report(AuditReport.model_validate(report))
            exported['diagnostics'] = [item.model_dump(mode='json') for item in
                                       evaluate_configuration_diagnostics(normalized)]
            self.send_json(200, exported)
        except subprocess.TimeoutExpired:
            self.send_json(504, {"error": "L'audit a dépassé 120 secondes."})
        except Exception:
            self.send_json(500, {"error": "L'audit a échoué."})
        finally:
            lock.release()


def main() -> None:
    if not CLI.is_file():
        print("ATTENTION : cli.py introuvable à la racine de :", ROOT, file=sys.stderr)
    try:
        port = int(os.environ.get("CONFIG_STUDIO_PORT", "8000"))
        server = LocalServer(("127.0.0.1", port), Handler)
    except OSError as exc:
        raise SystemExit(f"Impossible d'ouvrir 127.0.0.1:{port} : {exc}") from exc
    print(f"Config Studio : http://127.0.0.1:{port}")
    print("Appuyez sur Ctrl+C pour arrêter le serveur.")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\nArrêt du serveur.")
    finally:
        server.server_close()


if __name__ == "__main__":
    main()
