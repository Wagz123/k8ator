"""Storage quantity conversion shared by admission and transfer workers."""
import re

QUANTITY = re.compile(
    r"([+-])?(?:([0-9]+)(\.[0-9]*)?|(\.[0-9]+))(?:[eE]([+-]?[0-9]+)|(Ki|Mi|Gi|Ti|Pi|Ei|[kMGTPE]|m|u|n))?"
)
BINARY = {"Ki": 1, "Mi": 2, "Gi": 3, "Ti": 4, "Pi": 5, "Ei": 6}
DECIMAL = {"k": 1, "M": 2, "G": 3, "T": 4, "P": 5, "E": 6}
INT64_MAX = 2**63 - 1


# Keep the mantissa and exponent integral. A floating-point conversion can round two
# different capacities to the same byte count on large volumes.
def quantity_bytes(value):
    """Integer bytes for one API resource.Quantity, rounded away from zero like Quantity.Value."""
    if isinstance(value, bool) or value is None:
        raise ValueError("Storage quantity is missing")
    text = str(value).strip()
    match = QUANTITY.fullmatch(text)
    if not match:
        raise ValueError(f"Storage quantity {text!r} is not a Kubernetes quantity")
    sign = -1 if match.group(1) == "-" else 1
    if match.group(2) is not None:
        fraction = (match.group(3) or ".")[1:]
        digits = match.group(2) + fraction
    else:
        digits = match.group(4)[1:]
        fraction = digits
    if not digits:
        digits = "0"
    exponent = int(match.group(5) or "0") - len(fraction)
    if abs(exponent) > 10000:
        raise ValueError(f"Storage quantity {text!r} is not a Kubernetes quantity")
    suffix = match.group(6) or ""
    mantissa = int(digits)
    if suffix in BINARY:
        mantissa *= 1024 ** BINARY[suffix]
    elif suffix in {"m", "u", "n"}:
        exponent -= {"m": 3, "u": 6, "n": 9}[suffix]
    elif suffix in DECIMAL:
        exponent += 3 * DECIMAL[suffix]
    if exponent >= 0:
        numerator, denominator = mantissa * (10**exponent), 1
    else:
        numerator, denominator = mantissa, 10 ** (-exponent)
    quotient, remainder = divmod(numerator, denominator)
    if remainder:
        quotient += 1
    result = sign * quotient
    if result > INT64_MAX or result < -INT64_MAX:
        raise ValueError(f"Storage quantity {text!r} is outside int64")
    return result
