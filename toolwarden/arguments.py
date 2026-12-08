"""Validate discovered schemas without resolving network or file references."""
from jsonschema import validators
from referencing import Registry
from referencing.exceptions import NoSuchResource


def _no_remote_reference(uri):
    raise NoSuchResource(ref=uri)


def argument_error(schema, arguments):
    try:
        cls = validators.validator_for(schema)
        cls.check_schema(schema)
        validator = cls(schema, registry=Registry(retrieve=_no_remote_reference))
        error = next(validator.iter_errors(arguments), None)
        if error:
            path = ".".join(str(p) for p in error.absolute_path) or "arguments"
            return f"Invalid {path}: does not satisfy the tool schema ({error.validator})"
    except Exception:
        return "The tool schema could not be validated without external references"
    return None
