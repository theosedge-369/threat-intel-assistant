FROM ghcr.io/astral-sh/uv:python3.12-bookworm-slim

ARG UID=1000
ARG GID=1000

RUN getent group "${GID}" >/dev/null 2>&1 || groupadd -g "${GID}" appgrp \
 && id -u "${UID}" >/dev/null 2>&1 || useradd -m -u "${UID}" -g "${GID}" -s /bin/bash app

WORKDIR /app

COPY pyproject.toml ./
RUN uv pip install --system --no-cache \
      anthropic httpx feedparser "apscheduler<4" pydantic pyyaml trafilatura lxml_html_clean

COPY src/ ./src/
COPY dryrun.py ./

RUN chown -R "${UID}:${GID}" /app

USER ${UID}:${GID}

ENV PYTHONUNBUFFERED=1 \
    PYTHONDONTWRITEBYTECODE=1

CMD ["python", "-m", "src.main"]
