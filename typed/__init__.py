"""Typed input and output models for the Fortinet FortiGuard SOCaaS connector (one (input, output) model pair per operation)."""
from .models import (  # noqa: F401
    OPERATION_MODELS,
    PLATFORM_STEP_MODELS,
    AttachmentRecord,
    validate,
    validate_input,
    validate_step_output,
)
