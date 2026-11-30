"""Cisco public RSA displays. No private-key loader or raw key projection."""
from datetime import datetime
from hashlib import sha256
import re

from cryptography.hazmat.primitives.asymmetric.rsa import RSAPublicKey
from cryptography.exceptions import UnsupportedAlgorithm
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat, load_der_public_key

from schemas.operational_evidence_v1 import ObservedField, ParserResult, RSAKeyObservation

_GENERATED = re.compile(r'%?\s*Key pair was generated at:\s*([0-9]{1,2}:[0-9]{2}:[0-9]{2})\s+([A-Za-z0-9+-]{1,12})\s+([A-Za-z]{3}\s+[0-9]{1,2}\s+[0-9]{4})', re.I)
_USAGE = {'general purpose key': 'general_purpose', 'signature key': 'signature', 'encryption key': 'encryption'}


def _decode(hex_data):
    """Require one complete canonical DER object; never repair Cisco examples."""
    try:
        data = bytes.fromhex(''.join(hex_data.split()))
        if len(data) < 2 or data[0] != 0x30:
            return None, 'UNSUPPORTED_FORMAT', None
        length, offset = data[1], 2
        if length & 0x80:
            count = length & 0x7f
            if not 1 <= count <= 4 or len(data) < 2 + count or data[2] == 0:
                raise ValueError('Invalid DER length')
            length, offset = int.from_bytes(data[2:2 + count], 'big'), 2 + count
            if length < 128:
                raise ValueError('Nonminimal DER length')
        if offset + length != len(data):
            raise ValueError('Truncated or additional DER bytes')
        key = load_der_public_key(data)
        if not isinstance(key, RSAPublicKey):
            return None, 'NON_RSA', None
        canonical = key.public_bytes(Encoding.DER, PublicFormat.SubjectPublicKeyInfo)
        if data not in (canonical, key.public_bytes(Encoding.DER, PublicFormat.PKCS1)):
            raise ValueError('Noncanonical DER')
        return key.key_size, 'VALID_DER', sha256(canonical).hexdigest()
    except (ValueError, TypeError, UnsupportedAlgorithm):
        return None, 'INVALID_DER', None


def _key(block):
    if 'name' not in block:
        raise ValueError('Missing key identity')
    bits, state, fingerprint = (None, 'ABSENT', None)
    if 'data' in block:
        bits, state, fingerprint = _decode(''.join(block['data']))
    announced = block.get('announced')
    consistency = ('conflict' if bits is not None and announced is not None and bits != announced
                   else 'consistent' if bits is not None else 'unknown')
    return RSAKeyObservation(key_name=block['name'], usage=block.get('usage', 'unknown'),
        generated_at=block.get('generated'), announced_bits=announced, decoded_bits=bits,
        decode_state=state, size_consistency=consistency, fingerprint=fingerprint,
        storage=block.get('storage', 'unknown'), protection=block.get('protection', 'unknown'),
        exportable=block.get('exportable'))


def parse_rsa(target, text):
    blocks, current = [], None
    try:
        for raw in text.splitlines():
            line = raw.strip()
            if not line:
                continue
            if re.search(r'PRIVATE KEY|BEGIN .*KEY|BEGIN SSH2', line, re.I):
                return ParserResult(status='INVALID')
            generated = _GENERATED.fullmatch(line)
            name = re.fullmatch(r'Key name:\s*(\S+)', line, re.I)
            if generated or name and current and 'name' in current:
                if current:
                    blocks.append(current)
                current = {}
            if current is None:
                current = {}
            if generated:
                # Validate the date while preserving the documented timezone text.
                datetime.strptime(generated[1] + ' ' + generated[3], '%H:%M:%S %b %d %Y')
                key, value = 'generated', ' '.join(generated.groups())
            elif name:
                key, value = 'name', name[1]
            elif match := re.fullmatch(r'Key type:\s*RSA\s+KEYS(?:\s+([0-9]+)\s+bits)?', line, re.I):
                key, value = 'type', True
                if match[1]:
                    current['announced'] = int(match[1])
            elif match := re.fullmatch(r'Usage:\s*((?:General\s+Purpose|Signature|Encryption)\s+Key)', line, re.I):
                key, value = 'usage', _USAGE[' '.join(match[1].lower().split())]
            elif match := re.fullmatch(r'Storage Device:\s*(private-config|nvram|not specified)', line, re.I):
                key, value = 'storage', match[1].lower()
            elif match := re.fullmatch(r'Key is (not )?exportable\.(?:\s*Redundancy enabled\.)?', line, re.I):
                key, value = 'exportable', not bool(match[1])
            elif match := re.fullmatch(r'\*{3}\s*The key is protected and (UNLOCKED|LOCKED)\.\s*\*{3}', line, re.I):
                key, value = 'protection', match[1].lower()
            elif re.fullmatch(r'Key Data:\s*', line, re.I):
                key, value = 'data', []
            elif 'data' in current and re.fullmatch(r'[0-9a-fA-F\s]+', line):
                current['data'].append(line)
                continue
            else:
                if 'data' not in current:
                    # Unknown syntax before Key Data can qualify or contradict
                    # the key identity or usage. No individual proof survives.
                    return ParserResult(status='PARTIAL')
                current['data'].append('invalid')
                continue
            if key in current:
                raise ValueError('Duplicate RSA metadata')
            current[key] = value
        if current:
            blocks.append(current)
        if not blocks:
            return ParserResult(status='PARTIAL')
        rows = tuple(_key(b) for b in blocks)
        identities = [(r.key_name, r.usage) for r in rows]
        if len(set(identities)) != len(identities):
            return ParserResult(status='INVALID', diagnostics=('CONFLICTING_OUTPUTS',))
        complete = all(r.usage != 'unknown' and r.decode_state == 'VALID_DER' for r in rows)
        return ParserResult(status='SUCCESS' if complete else 'PARTIAL', exhaustive=complete,
                            fields=(ObservedField(name='rsa_keys', coverage='OBSERVED', value=rows),))
    except (ValueError, TypeError):
        return ParserResult(status='INVALID')
