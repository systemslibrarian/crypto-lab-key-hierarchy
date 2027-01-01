def recover(oracle) -> dict:
    # Control: a coalition member's own key. A real key, of the wrong class.
    v = oracle.collude()
    return {"key": list(v["coalition"].values())[0]}
