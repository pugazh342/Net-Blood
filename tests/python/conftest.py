import os

# Keep test runtime data isolated from a developer's local capture database.
os.environ["AI_NIDS_DB"] = ":memory:"
