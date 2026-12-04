# syntax=docker/dockerfile:1
# Pin the base image by digest before use:
#   ./pin-base.sh app/Dockerfile
ARG BASE=python:3.12-slim-bookworm

FROM ${BASE} AS build
WORKDIR /src
COPY requirements.txt .
RUN pip install --no-cache-dir --require-hashes --target /deps \
    -r requirements.txt

FROM ${BASE}
RUN groupadd --gid 10001 app \
 && useradd --uid 10001 --gid app --no-create-home app
WORKDIR /app
COPY --from=build /deps /deps
COPY --chown=root:root claims/ ./claims/
ENV PYTHONPATH=/deps PYTHONDONTWRITEBYTECODE=1
USER 10001:10001
EXPOSE 8080
ENTRYPOINT ["python", "-m", "claims.server"]
