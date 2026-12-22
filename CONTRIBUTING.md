# Contributing to mcp-guard

Thanks for helping. This project aims to stay small, readable and dependency-free.

## Ground rules

- Python 3.10+, standard library only. New runtime dependencies will not be accepted.
- Security tools must be honest. If a defence is pattern-based, say so in the docs.
- Keep changes focused. One pull request, one idea.

## Getting started

```bash
git clone https://github.com/devsoniclk/mcp-guard
cd mcp-guard
pip install -e .
mcp-guard demo                   # sanity check: five decisions, exits 1 if one is wrong
python -m unittest discover -s tests
python -m mcp_guard.corpus       # 25 messages, each with the decision it should get
```

## Where to start

Look for issues labelled [good first issue](https://github.com/devsoniclk/mcp-guard/labels/good%20first%20issue). Comment on one to say you are taking it. Easy wins that need no issue: more secret patterns, more argument deny rules, a new case in `mcp_guard/corpus.json`, doc fixes.

## Pull requests

1. Fork and create a branch.
2. Add or update an example or test that shows the behaviour.
3. Describe what changed and why. Mention any bypass you know of.
4. Make sure `mcp-guard demo` and `python -m unittest discover -s tests` still pass.

## Reporting a bypass

If you find a way past a rule, open an issue with the input that gets through. For anything sensitive, use GitHub's private vulnerability reporting on this repo.

By contributing you agree your work is released under the MIT license.
