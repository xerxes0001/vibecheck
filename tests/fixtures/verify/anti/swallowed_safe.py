import logging


def load():
    try:
        return int("1")
    except Exception:
        logging.exception("could not load")
        return 0
