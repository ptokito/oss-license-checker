# Routewise web service: the core product (FICTIONAL lab target).
#
# Each import below brings in code Routewise did not write. An auditor's
# job is to account for every one of them.

from flask import Flask, jsonify, request      # open source package
from unidecode import unidecode                # open source package
import requests                                # open source package

from app.geo_utils import haversine_km         # pasted from the internet
from vendor.fastcsv.fastcsv import parse_stops # copied from another project

app = Flask(__name__)


@app.route("/plan", methods=["POST"])
def plan_route():
    """Accept a CSV of stops and return them with clean names and distances."""
    stops = parse_stops(request.get_data(as_text=True))
    for i, stop in enumerate(stops):
        # Clean accented characters so driver devices display names correctly
        stop["name"] = unidecode(stop["name"])
        # Distance from the previous stop (0 for the first stop)
        if i == 0:
            stop["km_from_prev"] = 0.0
        else:
            prev = stops[i - 1]
            stop["km_from_prev"] = round(
                haversine_km(prev["lat"], prev["lon"], stop["lat"], stop["lon"]), 2
            )
    return jsonify(stops)


def geocode(address):
    """Look up coordinates with the mapping provider (placeholder URL)."""
    resp = requests.get("https://maps.example.com/geocode", params={"q": address})
    return resp.json()
