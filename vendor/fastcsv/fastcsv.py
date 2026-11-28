# fastcsv: tiny parser for delivery-stop CSV files
# Copyright (C) 2019 Example Upstream Authors (FICTIONAL, for lab use)
#
# This program is free software; you can redistribute it and/or modify
# it under the terms of the GNU General Public License as published by
# the Free Software Foundation; either version 2 of the License, or
# (at your option) any later version.
#
# SPDX-License-Identifier: GPL-2.0-or-later
#
# LAB NOTE: An engineer copied this file into the Routewise codebase
# instead of installing it as a package. Scanners that only read
# requirements.txt will not see it.


def parse_stops(text):
    """Turn lines like 'name,lat,lon' into a list of stop dictionaries."""
    stops = []
    for line in text.strip().splitlines():
        # Skip blank lines and comment lines
        if not line.strip() or line.startswith("#"):
            continue
        name, lat, lon = line.split(",")
        stops.append({"name": name.strip(), "lat": float(lat), "lon": float(lon)})
    return stops
