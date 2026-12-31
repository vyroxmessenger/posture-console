"""Single source of truth for the product name.

The name appears nowhere else in the codebase: the API exposes it at /api/meta,
the frontend and the generated reports read it from there.
"""
PRODUCT_NAME = "Cloud Guard"
PRODUCT_TAGLINE = "Cloud security posture, IAM audit and alerting"
PRODUCT_VERSION = "0.9.0"
