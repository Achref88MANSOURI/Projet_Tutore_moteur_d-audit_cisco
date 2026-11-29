"""Cisco show ip ssh: exact protocol versions and authentication parameters."""
import re

from schemas.operational_evidence_v1 import ObservedField, ParserResult

SSH_NEGATIVES = {
    '%ssh has not been enabled': False,
    '%please create rsa keys to enable ssh.': True,
    '%please create rsa keys to enable ssh (and of atleast 768 bits for ssh v2).': False,
}
_EXTRA = re.compile(r'(?:Authentication (?:methods|Publickey Algorithms)|Hostkey Algorithms|'
                    r'Encryption Algorithms|MAC Algorithms|KEX Algorithms|'
                    r'Minimum expected Diffie Hellman key size|Modulus Size|'
                    r'DH key size)\s*:.*', re.I)
_SECSH = re.compile(r'IOS Keys in SECSH format\([a-z0-9-]+,\s*base64 encoded\)\s*:\s*(\S+)', re.I)
_SECSH_LINE = re.compile(r'(?:(?:ssh-rsa|ecdsa-sha2-nistp(?:256|384|521))\s+)?[A-Za-z0-9+/]{16,}={0,2}')


def parse_ssh(target, text):
    values, seen, complete = {}, set(), True
    secsh = False
    def put(name, value):
        if name in values and values[name] != value:
            raise ValueError('Contradictory SSH field')
        values[name] = value
    try:
        for raw in text.splitlines():
            line = raw.strip()
            if not line:
                continue
            if re.search(r'PRIVATE KEY', line, re.I):
                return ParserResult(status='INVALID')
            if match := _SECSH.fullmatch(line):
                secsh = match[1].upper() != 'NONE'
                continue
            if secsh and _SECSH_LINE.fullmatch(line):
                continue
            if not re.fullmatch(r'Modulus Size\s*:\s*[0-9]+\s+bits', line, re.I):
                secsh = False
            lower = line.casefold()
            if lower in seen:
                raise ValueError('Repeated SSH display line')
            seen.add(lower)
            if lower in SSH_NEGATIVES:
                put('enabled', False)
                if SSH_NEGATIVES[lower]:
                    put('rsa_keys_absent', True)
            elif match := re.fullmatch(r'SSH (Enabled|Disabled)\s*-\s*version\s+([0-9]+\.[0-9]+)', line, re.I):
                put('enabled', match[1].lower() == 'enabled')
                put('ssh_version', match[2])
            elif match := re.fullmatch(r'Authentication timeout:\s*([0-9]+)\s+secs?;\s*Authentication retries:\s*([0-9]+)', line, re.I):
                if 'timeout' in values or 'retries' in values:
                    raise ValueError('Repeated SSH parameters')
                put('timeout', int(match[1]))
                put('retries', int(match[2]))
            elif match := re.fullmatch(r'Authentication timeout:\s*([0-9]+)\s+secs?', line, re.I):
                if 'timeout' in values:
                    raise ValueError('Repeated timeout')
                put('timeout', int(match[1]))
            elif match := re.fullmatch(r'Authentication retries:\s*([0-9]+)', line, re.I):
                if 'retries' in values:
                    raise ValueError('Repeated retries')
                put('retries', int(match[1]))
            elif _EXTRA.fullmatch(line):
                continue  # In particular, DH size is never projected as an RSA modulus.
            elif re.match(r'SSH\s|Authentication (?:timeout|retries)', line, re.I):
                raise ValueError('Malformed SSH fact')
            else:
                complete = False
        fields = tuple(ObservedField(name=k, coverage='OBSERVED', value=v) for k, v in values.items())
        recognized = complete
        complete &= {'enabled', 'ssh_version', 'timeout', 'retries'} <= values.keys()
        if set(values) <= {'enabled', 'rsa_keys_absent'} and values.get('enabled') is False:
            complete = recognized  # A documented negative in a recognized display only.
        return ParserResult(status='SUCCESS' if complete else 'PARTIAL', exhaustive=complete, fields=fields)
    except (ValueError, TypeError):
        return ParserResult(status='INVALID')
