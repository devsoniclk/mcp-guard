"""A server that dies: reads one request, answers nothing, exits 3."""
import sys

for _ in sys.stdin:
    break
sys.exit(3)
