def generate_errors(errors, f):
    # Exact/regex match to create {CODE: ErrorClassName}
    exact_match = []
    regex_match = []

    # Find out what subclasses to import and which to create
    import_base, create_base = set(), {}
    # Deduplicate specs preserving last definition semantics (matching sequential class defs)
    error_specs = {}
    for error in errors:
        if error.subclass_exists:
            import_base.add(error.subclass)
        else:
            create_base[error.subclass] = error.int_code

        if error.has_captures:
            regex_match.append(error)
        else:
            exact_match.append(error)

        error_specs[error.name] = (
            error.subclass,
            error.description,
            error.capture_name,
        )

    sorted_import_base = sorted(import_base)
    sorted_create_base = sorted(create_base.items(), key=lambda t: t[1])

    # Imports and new subclass creation
    f.write(
        "from .rpcbaseerrors import RPCError, {}\n".format(
            ", ".join(sorted_import_base)
        )
    )

    for cls, int_code in sorted_create_base:
        f.write("\n\nclass {}(RPCError):\n    code = {}\n".format(cls, int_code))

    # Compact metadata specs for on-demand error class creation
    f.write("\n\n_ERROR_SPECS = {\n")
    for name, (subclass, description, capture_name) in error_specs.items():
        f.write(
            "    {!r}: ({}, {!r}, {!r}),\n".format(
                name, subclass, description, capture_name
            )
        )
    f.write("}\n\n_EXACT_ERROR_NAMES = {\n")
    for error in exact_match:
        f.write("    {!r}: {!r},\n".format(error.pattern, error.name))
    f.write("}\n\n_REGEX_ERROR_NAMES = (\n")
    for error in regex_match:
        f.write("    ({!r}, {!r}),\n".format(error.pattern, error.name))
    f.write(")\n")

    f.write(
        '''

def _make_simple_methods(name, description):
    def __init__(self, request):
        self.request = request
        super(Exception, self).__init__(description + self._fmt_request(self.request))

    def __reduce__(self):
        return type(self), (self.request,)

    __init__.__qualname__ = f"{name}.__init__"
    __reduce__.__qualname__ = f"{name}.__reduce__"
    return __init__, __reduce__


def _make_capture_methods(name, description, capture_name):
    def __init__(self, request, capture=0):
        self.request = request
        value = int(capture)
        setattr(self, capture_name, value)
        super(Exception, self).__init__(
            description.format(**{capture_name: value}) + self._fmt_request(self.request)
        )

    def __reduce__(self):
        return type(self), (self.request, getattr(self, capture_name))

    __init__.__qualname__ = f"{name}.__init__"
    __reduce__.__qualname__ = f"{name}.__reduce__"
    return __init__, __reduce__


def _build_error_class(name):
    existing = globals().get(name)
    if existing is not None:
        return existing

    spec = _ERROR_SPECS.get(name)
    if spec is None:
        return None

    base_cls, description, capture_name = spec
    if capture_name is not None:
        init_fn, reduce_fn = _make_capture_methods(name, description, capture_name)
    else:
        init_fn, reduce_fn = _make_simple_methods(name, description)

    cls = type(
        name,
        (base_cls,),
        {
            "__module__": __name__,
            "__doc__": None,
            "__init__": init_fn,
            "__reduce__": reduce_fn,
        },
    )
    return globals().setdefault(name, cls)


def __getattr__(name):
    if name in _ERROR_SPECS:
        return _build_error_class(name)
    if name == "rpc_errors_dict":
        d = {
            pattern: _build_error_class(cls_name)
            for pattern, cls_name in _EXACT_ERROR_NAMES.items()
        }
        return globals().setdefault("rpc_errors_dict", d)
    if name == "rpc_errors_re":
        t = tuple(
            (pattern, _build_error_class(cls_name))
            for pattern, cls_name in _REGEX_ERROR_NAMES
        )
        return globals().setdefault("rpc_errors_re", t)
    raise AttributeError(f"module {__name__!r} has no attribute {name!r}")


def __dir__():
    return sorted(
        set(globals())
        | _ERROR_SPECS.keys()
        | {"rpc_errors_dict", "rpc_errors_re"}
    )
'''
    )

    eager_exports = ["RPCError"] + sorted_import_base + [c for c, _ in sorted_create_base]
    f.write(
        "\n\n__all__ = (\n    "
        + ",\n    ".join(repr(x) for x in eager_exports)
        + ",\n    *tuple(_ERROR_SPECS),\n    'rpc_errors_dict',\n    'rpc_errors_re',\n)\n"
    )
