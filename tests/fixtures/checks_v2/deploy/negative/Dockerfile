FROM python:3.11-slim AS build
RUN pip wheel --no-cache-dir --wheel-dir /wheels .

FROM gcr.io/distroless/python3:debian12
COPY --from=build /wheels /wheels
USER 65532
WORKDIR /app
