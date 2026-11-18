# VAI records image: env0 v0.2 plus the response log and the admin gate (vai_env0_records.py).
# The base is pinned by digest; records.patch comes from make_patch.py and must apply exactly.
FROM ghcr.io/benchflow-ai/env0@sha256:eeef0fc5ac0d16bf22280e4c8b74f4dcd9bb60bdab665a03631fbcb02e788870
COPY vai_env0_records.py /usr/local/lib/python3.12/site-packages/vai_env0_records.py
COPY records.patch /tmp/vai-records.patch
RUN cd /usr/local/lib/python3.12/site-packages \
    && patch -p1 --forward --fuzz=0 < /tmp/vai-records.patch \
    && rm /tmp/vai-records.patch \
    && python3 -m py_compile vai_env0_records.py mock_*/api/app.py mock_*/state/action_log.py
