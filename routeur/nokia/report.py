"""Compatibility entry point for the public Nokia HTML export."""


def report_html(audit, catalog):
    from reporting import exports
    return exports(audit, {}, catalog=catalog)["html"]
