"""The fixture servers the contract suite serves its pages from (P8-08), moved out of `tests/` so that the harness imports nothing from the frozen Python's test tree.

Each server is a script that runs as its own process (`python3 <script> <portfile> [args]`) and shares the helpers beside it (`fixture_dump`, `fixture_life`) by directory, so
this directory is also a plain script directory: nothing here imports `iris` or `tests`.
"""
