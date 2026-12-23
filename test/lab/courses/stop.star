"""Stops the lab cleanly: the inner containers, then the lab VM."""

load("//courses/settings.star", "lab_params", "stop_lab")

PARAMS = lab_params()

def main(ctx):
    stop_lab(ctx.params)
