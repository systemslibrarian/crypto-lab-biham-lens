def recover(oracle) -> bytes:
    # The lab's weak 4-bit S-box (the S-box Analysis tab shows it too).
    # The cipher applies it to both 4-bit halves of a byte: high half and low half.
    sbox = (0xE, 0x4, 0xD, 0x1, 0x2, 0xF, 0xB, 0x8, 0x3, 0xA, 0x6, 0xC, 0x5, 0x9, 0x0, 0x7)

    model = oracle.info(None)
    # model is a dict: input_difference (1), target_difference (18 = 0x12),
    # pair_count (128) and key_distribution (a sentence).
    pairs = oracle.pairs(None)
    # pairs is a list of 128 dicts. Each has four integers from 0 to 255:
    # p1 and p2 (two plaintexts with p1 XOR p2 = 1) and c1 and c2 (their ciphertexts).
    print(model["target_difference"], pairs[0])

    # TODO: find K4 from the pairs.
    # Hint: the last round ends with c = S(x) XOR K4. For the right K4, undoing
    # these two steps on c1 and c2 gives two values that differ by
    # target_difference more often than for any other guess.
    best = 0
    return bytes([best])  # exactly one byte
