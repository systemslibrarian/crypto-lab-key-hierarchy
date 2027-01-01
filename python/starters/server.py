def recover(oracle) -> dict:
    # One call per game: your coalition pools its keys.
    v = oracle.collude()
    # v["M"]: the RSA modulus, as a decimal string (int(v["M"]) to compute with it).
    # v["t"][name]: each class's public integer t.
    # v["below"][name]: the classes each class may read (itself included).
    # v["coalition"]: your two classes and their keys K = k0^t mod M, as decimal strings.
    # v["target"]: the class whose key you must derive. Neither of you may read it.
    # Return the key as a decimal string. TODO: derive it. This guesses.
    return {"key": "1"}
