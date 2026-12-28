"""NGINX H3 behavior starts from the existing H2 validation seam for RED."""
from connector_native_tests.nginx_h2 import (
    BODY, P4_BODY, NativeLaneError, verify_host_and_native, verify_wire,
)
