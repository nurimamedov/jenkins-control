import copy

from .alpha_beta import PROFILE as _ALPHA_BETA_PROFILE


_REGISTRY = (_ALPHA_BETA_PROFILE,)


def registered_profiles():
    """Return isolated copies of the versioned built-in profile registry."""
    return tuple(copy.deepcopy(dict(profile)) for profile in _REGISTRY)
