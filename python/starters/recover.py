def recover(oracle) -> bytes:
    model = oracle.info(None)
    pairs = oracle.pairs(None)
    # TODO: partially invert the final S-box under every one-byte K4 guess,
    # count the public target difference, and return the unique leader.
    _ = model, pairs
    return bytes([0])

