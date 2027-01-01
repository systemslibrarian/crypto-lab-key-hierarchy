"""Public constructor."""

from labkit.game import HierGame


def create_game(exercise="ad-hoc", rng=None):
    """Create one fresh game: a fresh modulus, assignment and coalition."""
    return HierGame(exercise) if rng is None else HierGame(exercise, rng)


__all__ = ["create_game"]
