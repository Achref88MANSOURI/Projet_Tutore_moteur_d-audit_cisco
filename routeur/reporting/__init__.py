"""Presentation of producer-bound public audit results."""
from .model import project
from .render import render


def exports(audit, normalized, observations=None, *, catalog=None):
    report = project(audit, normalized, observations, catalog=catalog)
    return {"report": report, "html": render(report)}
