# pgsesame for CI systems without Python: docker run ghcr.io/almostly/pgsesame plan ...
# Published by .github/workflows/release.yml with each version tag (amd64, arm64).
# images by digest, dependencies from uv.lock with their hashes (Dependabot
# keeps the digests current)
FROM python:3.12-slim@sha256:5b5fe805d367f8f5a359ded6ab2652b7f9a206453ee6ee789c0045ba6ec15016

COPY --from=ghcr.io/astral-sh/uv:0.10@sha256:72ab0aeb448090480ccabb99fb5f52b0dc3c71923bffb5e2e26517a1c27b7fec /uv /usr/local/bin/uv

WORKDIR /src
COPY pyproject.toml uv.lock README.md LICENSE ./
COPY src ./src
# the Redshift extra too (IAM credentials, the Data API): the image is for any target
RUN uv export --frozen --no-dev --extra redshift --no-emit-project -o /tmp/req.txt \
    && uv pip install --system --no-cache --require-hashes -r /tmp/req.txt \
    && uv pip install --system --no-cache --no-deps . \
    && rm -rf /src /tmp/req.txt /usr/local/bin/uv

# no root: pgsesame only reads a spec and talks to a database
RUN useradd --create-home --uid 10001 sesame
USER sesame
WORKDIR /work

ENTRYPOINT ["sesame"]
CMD ["--help"]
