# Distance helpers for route planning.
#
# The function below was copied from a public GitHub gist (FICTIONAL
# source for this lab): gist.github.com/example-user/haversine
# The gist had no license attached. Code with no license is
# "all rights reserved" by default, so Routewise has no clear right
# to use it.

import math


def haversine_km(lat1, lon1, lat2, lon2):
    """Straight-line distance in kilometers between two map points."""
    r = 6371.0  # Earth's radius in kilometers
    p1, p2 = math.radians(lat1), math.radians(lat2)
    dp = math.radians(lat2 - lat1)
    dl = math.radians(lon2 - lon1)
    a = math.sin(dp / 2) ** 2 + math.cos(p1) * math.cos(p2) * math.sin(dl / 2) ** 2
    return 2 * r * math.asin(math.sqrt(a))
