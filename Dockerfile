# Two images: "web" (also used by the scheduler and migrations) and "worker".
# Only the worker contains Ansible and an SSH client.
FROM ubuntu:24.04 AS base
RUN apt-get update \
    && apt-get install -y --no-install-recommends python3.12 python3.12-venv ca-certificates \
    && rm -rf /var/lib/apt/lists/* \
    && useradd --uid 10001 --user-group --no-create-home --home-dir /tmp --shell /usr/sbin/nologin webgui \
    && python3.12 -m venv /venv
ENV PATH=/venv/bin:$PATH PYTHONUNBUFFERED=1 PYTHONDONTWRITEBYTECODE=1 PYTHONPATH=/app HOME=/tmp
WORKDIR /app

FROM base AS web
COPY gui/requirements-web.txt /tmp/requirements.txt
RUN pip install --no-cache-dir --require-hashes -r /tmp/requirements.txt && rm /tmp/requirements.txt
COPY gui/ /app/
USER 10001:10001
# Only the proxy can reach this port, and it overwrites X-Forwarded-For.
CMD ["uvicorn", "app.web:app", "--host", "0.0.0.0", "--port", "8000", "--proxy-headers", "--forwarded-allow-ips", "*", "--no-server-header"]

FROM base AS worker
RUN apt-get update \
    && apt-get install -y --no-install-recommends openssh-client sshpass \
    && rm -rf /var/lib/apt/lists/*
COPY gui/requirements-worker.txt /tmp/requirements.txt
RUN pip install --no-cache-dir --require-hashes -r /tmp/requirements.txt && rm /tmp/requirements.txt
COPY gui/ /app/
# Used when you run ansible-playbook by hand in this container.
ENV ANSIBLE_CONFIG=/repo/ansible/ansible.cfg \
    ANSIBLE_PRIVATE_KEY_FILE=/run/secrets/worker/ssh_key \
    ANSIBLE_SSH_COMMON_ARGS="-o UserKnownHostsFile=/repo/ansible/known_hosts"
WORKDIR /repo/ansible
USER 10001:10001
CMD ["python", "-m", "app.worker"]
