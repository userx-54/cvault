# syntax=docker/dockerfile:1
# CVault - image Docker
#
# Trois étapes :
#   builder  installe les dépendances dans un environnement virtuel (outils de compilation inclus)
#   runtime  image publiée : seulement Python, les dépendances, le code et les règles (pas de compilateur,
#            pas de tests), utilisateur non root ; c'est l'image de « docker compose up »
#   test     runtime + pytest + tests : « docker compose run --rm tests » et l'intégration continue
#
# Construire : docker compose build        (ou docker build --target test -t cvault:tests .)
ARG PYTHON_VERSION=3.12

FROM python:${PYTHON_VERSION}-slim AS builder
ENV PIP_NO_CACHE_DIR=1 PIP_DISABLE_PIP_VERSION_CHECK=1
RUN apt-get update \
    && apt-get install -y --no-install-recommends build-essential \
    && rm -rf /var/lib/apt/lists/*
RUN python -m venv /opt/venv
ENV PATH=/opt/venv/bin:$PATH
COPY requirements.txt .
# setuptools fournit un vrai programme Windows sain (cli-64.exe) utilisé par la mesure de précision
RUN pip install -r requirements.txt setuptools==75.6.0

FROM python:${PYTHON_VERSION}-slim AS runtime
ARG VERSION=dev
ARG REVISION=unknown
LABEL org.opencontainers.image.title="CVault" \
      org.opencontainers.image.description="Analyse statique des fichiers reçus : hachage, règles de signatures, quarantaine chiffrée" \
      org.opencontainers.image.version="${VERSION}" \
      org.opencontainers.image.revision="${REVISION}" \
      org.opencontainers.image.licenses="NOASSERTION"
ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PYTHONPATH=/app/src \
    PATH=/opt/venv/bin:$PATH \
    CVAULT_CLES=/app/cles \
    DEMO_DEPOTS=/app/depots
RUN useradd --uid 1000 --create-home --shell /usr/sbin/nologin cvault
COPY --from=builder /opt/venv /opt/venv
WORKDIR /app
# code et règles appartiennent à root : l'utilisateur cvault peut les lire, pas les modifier
COPY src ./src
COPY rules ./rules
COPY examples ./examples
COPY config.toml ./
# dossiers de données (montés en volumes par Docker Compose), seuls endroits où cvault peut écrire
RUN mkdir -p quarantine logs donnees liberes reports samples demo cles depots imports \
    && chown cvault:cvault quarantine logs donnees liberes reports samples demo cles depots imports
USER cvault
EXPOSE 5000 8000 8001 8002
ENTRYPOINT ["python", "-m", "cvault"]
CMD ["--help"]

FROM runtime AS test
USER root
RUN pip install --no-cache-dir pytest==8.3.3
COPY pytest.ini ./
COPY tests ./tests
USER cvault
CMD ["test"]
