"""Allowlisted manual observations, separate from configuration facts."""
from datetime import datetime
from hashlib import sha256
import re
from xml.etree import ElementTree as ET
from typing import Literal
from pydantic import Field, StrictStr
from .models import Model

COMMANDS={'show version':('software-information',),
          'show chassis hardware':('chassis-inventory',),
          'show interfaces terse':('interface-information',),
          'show ntp associations':('ntp-associations-information','ntp-associations'),
          'show bgp summary':('bgp-information',),
          'show bgp neighbor':('bgp-information',),
          'show ospf neighbor':('ospf-neighbor-information',),
          'show isis adjacency':('isis-adjacency-information',),
          'show bfd session':('bfd-session-information',),
          'show ldp session':('ldp-session-information',),
          'show vrrp detail':('vrrp-information',),
          'show firewall':('firewall-information',),
          'show security pki local-certificate detail':(),
          'show security pki ca-certificate detail':()}


class CaptureInput(Model):
    command: StrictStr
    output: StrictStr = Field(max_length=256*1024,repr=False)
    source_file: StrictStr = Field(default='manual-capture',max_length=120)
    captured_at: StrictStr | None = None
    device_hostname: StrictStr | None = None
    certificate_id: StrictStr | None = Field(default=None,max_length=120)


class Observation(Model):
    capture_id: str
    command: str
    source_file: str
    captured_at: str | None
    status: Literal['SUCCESS','PARTIAL','INVALID','UNSUPPORTED']
    identity: Literal['MATCHED','CONFLICT','UNVERIFIED']
    exhaustive: bool = False
    fields: dict = Field(default_factory=dict)
    diagnostics: tuple[str,...] = ()


class JunosEvidenceNeed(Model):
    control_id: str
    required_fields: tuple[str,...]
    suggested_command: str | None = None
    limitation: str='Collecting this source alone may not establish the CIS decision.'


class JunosOperationalEvidenceV1(Model):
    version: Literal['1.0.0']='1.0.0'
    operation_id: str
    limitation: str='MANUAL_CAPTURE_ORIGIN_AND_FRESHNESS_UNVERIFIED'
    captures: tuple[Observation,...]
    needs: tuple[JunosEvidenceNeed,...] = ()


def parse_capture(value,document):
    value=CaptureInput.model_validate(value)
    command=value.command.removesuffix(' | display xml').strip()
    ca_match=re.fullmatch(r'show security pki ca-certificate ca-profile ([A-Za-z0-9_.:-]{1,80}) detail',command)
    ca_profile=ca_match[1] if ca_match else None
    if ca_match:command='show security pki ca-certificate detail'
    text=value.output
    capture_id=sha256(value.model_dump_json().encode()).hexdigest()[:32]
    fields={};diagnostics=[];status='PARTIAL';exhaustive=False
    if command not in COMMANDS and command!='certificate-chain-pem':status='UNSUPPORTED';diagnostics.append('Command not in Junos observation registry')
    elif len(text.encode())>256*1024:status='INVALID';diagnostics.append('Capture byte limit exceeded')
    elif any(marker in text.upper() for marker in ('<!DOCTYPE','<!ENTITY','ACCESS-DENIED','ACCESS DENIED','---(MORE','[TRUNCATED]')):
        status='INVALID';diagnostics.append('Unsafe, incomplete or rejected capture')
    elif command=='certificate-chain-pem':
        try:
            from cryptography import x509
            from cryptography.hazmat.primitives import hashes
            certs=x509.load_pem_x509_certificates(text.encode())
            if not value.certificate_id or not 1<=len(certs)<=12 or 'PRIVATE KEY' in text:raise ValueError('Public certificate chain and certificate identifier required')
            for child,issuer in zip(certs,certs[1:]):
                child.verify_directly_issued_by(issuer)
                if not issuer.extensions.get_extension_for_class(x509.BasicConstraints).value.ca:raise ValueError('Issuer is not a CA')
            root=certs[-1];root.verify_directly_issued_by(root)
            if not root.extensions.get_extension_for_class(x509.BasicConstraints).value.ca:raise ValueError('Trust anchor is not a CA')
            if value.captured_at:
                stamp=datetime.fromisoformat(value.captured_at.replace('Z','+00:00'))
                valid=stamp.tzinfo is not None and all(c.not_valid_before_utc<=stamp<=c.not_valid_after_utc for c in certs)
            else:valid=None
            fields={'certificate_id':value.certificate_id,'chain_signatures_valid':True,'valid_at_capture':valid,
                'root_fingerprint':root.fingerprint(hashes.SHA256()).hex(),'leaf_fingerprint':certs[0].fingerprint(hashes.SHA256()).hex(),
                'leaf_fingerprint_sha1':certs[0].fingerprint(hashes.SHA1()).hex(),'root_fingerprint_sha1':root.fingerprint(hashes.SHA1()).hex(),
                'self_signed':len(certs)==1,'chain_length':len(certs)}
            status='SUCCESS';exhaustive=True
        except Exception:status='INVALID';fields={};diagnostics.append('Invalid public certificate chain or signature')
    elif text.lstrip().startswith('<'):
        try:
            root=ET.fromstring(text)
            nodes=list(root.iter())
            if len(nodes)>40_000:raise ValueError('XML node limit exceeded')
            for node in nodes:node.tag=node.tag.split('}')[-1]
            if any(n.tag=='rpc-error' for n in nodes):raise ValueError('RPC error')
            selected=[n for n in nodes if n.tag in COMMANDS[command]]
            if len(selected)!=1:raise ValueError('XML response does not match command')
            data=selected[0]
            if command=='show version':
                for tag,key in [('host-name','hostname'),('product-model','model'),('junos-version','software_version')]:
                    values={n.text.strip() for n in data.iter(tag) if n.text and n.text.strip()}
                    if len(values)==1:fields[key]=next(iter(values))
                if not fields.get('software_version'):
                    for package in data.iter('package-information'):
                        name=package.findtext('name','');comment=package.findtext('comment','')
                        if name=='junos':
                            match=re.search(r'\[([^\]]+)\]',comment)
                            if match:fields['software_version']=match[1]
                exhaustive=all(k in fields for k in ('hostname','model','software_version'))
            elif command=='show interfaces terse':
                rows=[]
                for tag in ('physical-interface','logical-interface'):
                    for interface in data.iter(tag):
                        row={key:interface.findtext(key) for key in ('name','admin-status','oper-status')}
                        if row['name']:rows.append(row)
                fields['interfaces']=rows;exhaustive=True
            else:
                # Typed structural evidence, never a claim that a live protocol is secure.
                tags={'bgp-peer','ospf-neighbor','isis-adjacency','bfd-session','ldp-session','vrrp-instance','ntp-peer','chassis','filter-information'}
                fields['object_counts']={tag:sum(1 for _ in data.iter(tag)) for tag in tags if any(True for _ in data.iter(tag))}
                exhaustive=False
            status='SUCCESS' if exhaustive else 'PARTIAL'
        except (ET.ParseError,ValueError,RecursionError):status='INVALID';fields={};diagnostics.append('Invalid or mismatched Junos XML observation')
    elif command in ('show security pki local-certificate detail','show security pki ca-certificate detail'):
        records=[];current=None;fingerprint_block=False
        for line in text.splitlines():
            match=re.fullmatch(r'\s*Certificate identifier:\s*([A-Za-z0-9_.:-]{1,120})\s*',line)
            if match:
                current={'certificate_id':match[1],'fingerprints':{}}
                if ca_profile:current['ca_profile']=ca_profile
                records.append(current);fingerprint_block=False;continue
            if current is None:continue
            if line.strip().startswith('Fingerprint:'):fingerprint_block=True
            match=re.fullmatch(r'\s*(?:Fingerprint:\s*)?((?:[0-9a-fA-F]{2}:?){16,32})\s*\((sha1|sha256|md5)\)\s*',line)
            if match and fingerprint_block:
                digest=match[1].replace(':','').lower();algorithm=match[2]
                if len(digest)=={'sha1':40,'sha256':64,'md5':32}[algorithm]:current['fingerprints'][algorithm]=digest
        records=[r for r in records if r['fingerprints'].get('sha1') or r['fingerprints'].get('sha256')]
        fields={'certificates':records} if records else {}
        status='PARTIAL' if records else 'INVALID'
        diagnostics.append('Positive certificate bindings only; no complete store inventory claim')
    elif command=='show version':
        for pattern,key in [(r'^Hostname:\s*(\S+)\s*$','hostname'),(r'^Model:\s*(\S+)\s*$','model'),(r'^Junos:\s*(\S+)\s*$','software_version')]:
            matches=set(re.findall(pattern,text,re.M|re.I))
            if len(matches)==1:fields[key]=next(iter(matches))
            elif len(matches)>1:diagnostics.append('Conflicting version header fields')
        exhaustive=all(k in fields for k in ('hostname','model','software_version')) and not diagnostics
        status='SUCCESS' if exhaustive else 'PARTIAL'
    else:status='UNSUPPORTED';diagnostics.append('Provide documented XML output for this command')
    config_name=document.common.get('system',{}).get('identity',{}).get('hostname')
    observed_name=fields.get('hostname') or value.device_hostname
    identity='MATCHED' if config_name and observed_name==config_name else 'CONFLICT' if config_name and observed_name else 'UNVERIFIED'
    if fields.get('software_version') and document.software_version and fields['software_version']!=document.software_version:
        identity='CONFLICT';diagnostics.append('Observed and configured software versions differ')
    if value.captured_at:
        try:
            stamp=datetime.fromisoformat(value.captured_at.replace('Z','+00:00'))
            if stamp.tzinfo is None:raise ValueError()
        except ValueError:status='INVALID';fields={};diagnostics.append('Timezone-qualified capture timestamp required')
    if status in ('INVALID','UNSUPPORTED'):fields={};exhaustive=False
    return Observation(capture_id=capture_id,command=command,source_file=value.source_file,captured_at=value.captured_at,status=status,identity=identity,exhaustive=exhaustive,fields=fields,diagnostics=tuple(diagnostics))


def collect(captures,document,operation_id):
    if len(captures)>16:raise ValueError('Capture count limit exceeded')
    captures=tuple(CaptureInput.model_validate(c) for c in captures)
    if sum(len(c.output.encode()) for c in captures)>1024*1024:raise ValueError('Cumulative capture byte limit exceeded')
    return JunosOperationalEvidenceV1(operation_id=operation_id,captures=tuple(parse_capture(c,document) for c in captures))
