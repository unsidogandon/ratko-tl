from .tl import functions as _tl_functions

_g = globals()
for _name, _val in vars(_tl_functions).items():
    if not _name.startswith("_"):
        _g[_name] = _val
del _g, _name, _val

__all__ = list(_tl_functions.__all__)


def __getattr__(name):
    if name in _tl_functions._SUBMODULES:
        mod = getattr(_tl_functions, name)
        globals()[name] = mod
        return mod
    raise AttributeError(f"module {__name__!r} has no attribute {name!r}")


def __dir__():
    return sorted(set(globals()) | _tl_functions._SUBMODULES)
