def egcd(a, b):
    # Returns g, x, y with a * x + b * y == g == gcd(a, b).
    if b == 0:
        return a, 1, 0
    g, x, y = egcd(b, a % b)
    return g, y, x - (a // b) * y


def recover(oracle) -> dict:
    v = oracle.collude()
    M = int(v["M"])
    (a, ka), (b, kb) = list(v["coalition"].items())
    g, x, y = egcd(v["t"][a], v["t"][b])
    # K_a^x * K_b^y = k0^(x*t_a + y*t_b) = k0^g. A negative power is an inverse mod M.
    kg = pow(int(ka), x, M) * pow(int(kb), y, M) % M
    tt = v["t"][v["target"]]
    if tt % g:
        # Only k0^g: going on would mean taking a root modulo M.
        return {"key": "0"}
    return {"key": str(pow(kg, tt // g, M))}
