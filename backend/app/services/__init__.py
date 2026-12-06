"""Service layer: business rules and policy checks that more than one API surface (console /api, CLI /api/v1) needs.

HTTP handlers validate input and call these functions; they do not re-implement the checks. A rule enforced here is
enforced for every caller.
"""
