FROM python:3.13-slim
RUN apt-get update \
 && apt-get install -y --no-install-recommends mosquitto-clients \
 && rm -rf /var/lib/apt/lists/* \
 && pip install --no-cache-dir websockets cryptography aiomqtt
COPY securechannel.py bridge.py switchboard.py conduit_mqtt.py /app/
WORKDIR /app
# default role is the switchboard; override `command:` for the others
CMD ["python", "-u", "switchboard.py"]
