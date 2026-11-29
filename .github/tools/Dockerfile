# Pinned CI tools. ci.yml builds one stage at a time with --target. This file
# exists so Dependabot's docker ecosystem keeps every tag and digest current:
# it cannot see an image named inside a workflow, and it moves a FROM line's
# tag and digest together.
#
#   docker build --target <tool> -t vr-<tool> .github/tools
FROM rhysd/actionlint:1.7.12@sha256:b1934ee5f1c509618f2508e6eb47ee0d3520686341fec936f3b79331f9315667 AS actionlint
FROM ghcr.io/zizmorcore/zizmor:1.32.0@sha256:3014cc8f68f663935f69b3c3e0e41f5ce102b268d97db13db0f62208747f860d AS zizmor
FROM ghcr.io/gitleaks/gitleaks:v8.30.1@sha256:c00b6bd0aeb3071cbcb79009cb16a60dd9e0a7c60e2be9ab65d25e6bc8abbb7f AS gitleaks
