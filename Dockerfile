FROM python:3.14-slim@sha256:6d1ef73b35eb9aa9e2e268517bc82e2e8ec7a74dbac397b46c70b020331084d0 AS build
WORKDIR /src
COPY deploy/image.txt ./
RUN pip install --no-cache-dir --require-hashes --prefix=/out -r image.txt
COPY pyproject.toml README.md ./
COPY firebreak firebreak
RUN pip install --no-cache-dir --no-deps --prefix=/out .

FROM python:3.14-slim@sha256:6d1ef73b35eb9aa9e2e268517bc82e2e8ec7a74dbac397b46c70b020331084d0
COPY --from=build /out /usr/local
RUN mkdir /work && chown 10001:10001 /work && pip uninstall -y pip
ENV PYTHONUNBUFFERED=1 PYTHONDONTWRITEBYTECODE=1 TMPDIR=/work
VOLUME /work
WORKDIR /work
USER 10001:10001
HEALTHCHECK --start-period=5m CMD ["python", "-m", "firebreak.alive"]
ENTRYPOINT ["firebreak"]
CMD ["watch"]
