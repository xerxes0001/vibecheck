FROM python:3.11 AS build
RUN pip wheel --no-cache-dir --wheel-dir /wheels .

FROM node:latest AS runtime
ARG OPENAI_API_KEY
ENV SESSION_SECRET=$SESSION_SECRET
RUN chmod 777 /app/run.sh
WORKDIR /app
