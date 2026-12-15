"""First-match reachability over address bits, without enumerating IPs."""


from ipaddress import ip_address


class AmbiguousACL(ValueError):
    pass


def selector(value):
    """Return (fixed bits, values). Join IPv4 source and destination on 64 bits."""
    if 'source6' in value:
        mask = ((1 << value['length']) - 1) << (128 - value['length'])
        return mask, int(ip_address(value['source6'])) & mask
    mask = address = 0
    for key, wildcard in [('address', 'wildcard'), ('destination4', 'destination_mask')]:
        mask <<= 32
        address <<= 32
        if key in value:
            mask |= int(ip_address(value[wildcard])) ^ 0xffffffff
            address |= int(ip_address(value[key]))
    return mask, address & mask


def consume(remaining, rule):
    """Remove a match, splitting only on bits constrained by this rule."""
    mask, address = selector(rule)
    residual = []
    hit = False
    for fixed, bits in remaining:
        if (bits ^ address) & fixed & mask:
            residual.append((fixed, bits))
            continue
        hit = True
        extra = mask & ~fixed
        while extra:
            bit = extra & -extra
            fixed |= bit
            residual.append((fixed, bits | ((~address) & bit)))
            bits |= address & bit
            extra ^= bit
        if len(residual) > 8192:
            raise AmbiguousACL('ACL_PARTITION_LIMIT')
    return residual, hit
